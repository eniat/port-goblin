"""Lookup failures never read as clean results, the searchsploit offline fallback, one
NOT ASSESSED finding for NVD, bodies cut at the size limit, and the version in one place."""

from __future__ import annotations

import asyncio
import io
import tomllib
from datetime import date
from pathlib import Path

from rich.console import Console
from test_checks import FakeContext, es_host
from test_intel import FakeFetch, eol_index, fake_searchsploit, load, nvd, scan_result

from portgoblin import __version__
from portgoblin.analysis.versions import OFFLINE, Sources, VersionIntel
from portgoblin.checks import base as cb
from portgoblin.checks.databases import ElasticsearchUnauthenticated
from portgoblin.core.followup import HTTP_BODY_LIMIT, read_capped
from portgoblin.core.models import Report, ScanResult, Status, VersionRow
from portgoblin.intelligence.cache import USER_AGENT, FetchError, JsonCache
from portgoblin.intelligence.epss import epss_scores
from portgoblin.intelligence.kev import parse_kev
from portgoblin.output import terminal

ROOT = Path(__file__).parent.parent
SSH_CPE = "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"


class FailFor(FakeFetch):
    """Saved NVD answers, except for queries naming `failing`, which fail as given."""

    def __init__(self, failing: str, status: int | None = 503):
        super().__init__()
        self.failing = failing
        self.status = status

    def __call__(self, url, timeout, headers):
        if self.failing in url:
            self.urls.append(url)
            message = f"HTTP {self.status}" if self.status else "Name or service not known"
            raise FetchError(message, self.status)
        return super().__call__(url, timeout, headers)


def make_sources(tmp_path, fetch, edb=True, client=None):
    cache = JsonCache(tmp_path / "other", 24)
    client = client or nvd(tmp_path / "nvd", fetch)[0]
    return Sources(
        nvd=client,
        kev=lambda: parse_kev(load("kev_sample.json")),
        epss=lambda cves: epss_scores(cves, cache, fetch=lambda u, t, h: load("epss_sample.json")),
        eol=eol_index,
        exploitdb=fake_searchsploit()[0] if edb else None,
        metasploit=None,
        today=date(2026, 11, 27),
    )


def run(sources, result=None):
    return asyncio.run(VersionIntel(sources).run(result or scan_result()))


def render(report: Report, width: int = 160) -> str:
    buffer = io.StringIO()
    console = Console(file=buffer, width=width, color_system=None, highlight=False)
    terminal.render_report(console, report)
    return buffer.getvalue()


def intel_report(result, intel) -> Report:
    return Report(
        source="import",
        scan=result,
        findings=intel.findings,
        intel_run=True,
        version_rows=intel.rows,
        intel_missing=intel.missing,
        intel_notes=intel.notes,
    )


# 1. Per product: one lookup fails, the other works


def test_lookup_failing_for_one_product_only_marks_that_product(tmp_path):
    intel = run(make_sources(tmp_path, FailFor("openssh")))
    rows = {r.target: r for r in intel.rows}
    vsftpd, ssh = rows["10.0.0.12:21"], rows["10.0.0.12:22"]

    assert vsftpd.cves_checked and len(vsftpd.cves) == 3
    assert ssh.cve_lookup == "failed" and not ssh.cves
    assert ssh.level is Status.NOT_ASSESSED
    assert "CVEs not checked: NVD lookup failed (HTTP 503)" in ssh.notes

    (na,) = [f for f in intel.findings if f.title == "NVD"]
    assert na.status is Status.NOT_ASSESSED and na.hosts == ["10.0.0.12:22"]
    assert "NVD did not answer for 1 of 2 services" in na.observed
    assert "10.0.0.12:22: OpenSSH 8.9p1: CVEs not checked: NVD lookup failed (HTTP 503)" in (
        na.observed
    )
    assert "10.0.0.12:21" not in na.observed


def test_table_shows_unknown_not_zero(tmp_path):
    result = scan_result()
    out = render(intel_report(result, run(make_sources(tmp_path, FailFor("openssh")), result)))
    line = next(x for x in out.splitlines() if x.strip().startswith("10.0.0.12:22 "))
    assert "? (lookup failed)" in line and "NOT ASSESSED" in line
    assert " 0 " not in line.split("NOT ASSESSED")[1]
    assert "CVEs not checked for 1" in out
    assert "No CVE matches" not in out


def test_no_cve_matches_only_when_every_lookup_answered(tmp_path):
    host_only = ScanResult(hosts={})
    report = Report(source="import", scan=host_only, intel_run=True)
    assert "No CVE matches or end-of-life releases" in render(report)
    report.intel_missing = ["endoflife.date"]
    out = render(report)
    assert "End of life not checked" in out
    assert "end-of-life releases" not in out


def test_unknown_sources_show_question_marks():
    row = VersionRow(
        target="10.0.0.1:22",
        service="OpenSSH 8.9p1",
        cves=[],
        cve_lookup="ok",
        unchecked=["CISA KEV", "Exploit-DB", "Metasploit", "endoflife.date"],
    )
    cves, kev, _epss, edb, msf, eol = terminal._intel_cells(row)
    # No CVEs were found, so KEV and Metasploit have nothing to be unknown about.
    assert (cves, kev, msf) == ("0", "-", "?")
    assert edb == "?" and eol == "?"


def test_stale_nvd_cache_is_used_and_labelled(tmp_path):
    clock = [1_000_000.0]
    cache = JsonCache(tmp_path / "nvd", 24, clock=lambda: clock[0])
    from portgoblin.intelligence.nvd import NvdClient

    def client(fetch):
        return NvdClient(cache, fetch=fetch, sleep=lambda _s: None, api_key="")

    run(make_sources(tmp_path, None, client=client(FakeFetch())))
    clock[0] += 30 * 86400  # a month later the cache is stale and NVD is down
    intel = run(make_sources(tmp_path, None, client=client(FailFor("cpe", status=None))))
    ssh = next(r for r in intel.rows if r.target == "10.0.0.12:22")
    assert ssh.cves_checked and ssh.cves
    assert any(n.startswith("CVEs from the cache saved ") for n in ssh.notes)
    assert not any(f.title == "NVD" for f in intel.findings)


# 2. Offline fallback


def test_searchsploit_offline_fallback_is_a_manual_check(tmp_path):
    intel = run(make_sources(tmp_path, FailFor("vsftpd", status=None)))
    vsftpd = next(r for r in intel.rows if r.target == "10.0.0.12:21")
    assert vsftpd.cve_lookup == "failed" and vsftpd.possible_exploits
    assert vsftpd.level is Status.MANUAL_CHECK
    assert any(n.startswith(f"{OFFLINE}: 2 title matches") for n in vsftpd.notes)

    (offline,) = [f for f in intel.findings if "Exploit-DB title matches" in f.title]
    assert offline.title == "vsftpd 2.3.4: Exploit-DB title matches, CVEs not checked"
    assert offline.status is Status.MANUAL_CHECK and offline.prefix == "VER"
    assert f"{OFFLINE}: EDB 17491 vsftpd 2.3.4 - Backdoor" in offline.observed
    assert "(CVE-2011-2523)" in offline.observed
    assert "raised here as MANUAL CHECK" in offline.why_it_matters
    assert "searchsploit vsftpd 2.3.4" in offline.reproduce
    # No KEV or CVSS level is made up from title matches.
    assert not any(f.title.startswith("vsftpd 2.3.4: KEV") for f in intel.findings)


def test_offline_fallback_is_not_used_when_nvd_answered(tmp_path):
    intel = run(make_sources(tmp_path, FakeFetch()))
    assert not any("CVEs not checked" in f.title for f in intel.findings)
    assert all(r.cves_checked for r in intel.rows)


def test_no_fallback_without_searchsploit(tmp_path):
    intel = run(make_sources(tmp_path, FailFor("vsftpd", status=None), edb=False))
    vsftpd = next(r for r in intel.rows if r.target == "10.0.0.12:21")
    assert vsftpd.level is Status.NOT_ASSESSED and not vsftpd.possible_exploits


# 3. One NOT ASSESSED finding for NVD


def test_failed_lookups_give_one_nvd_finding_with_a_line_per_service(tmp_path):
    intel = run(make_sources(tmp_path, FailFor("cpe", status=None)))
    nvd_findings = [f for f in intel.findings if f.title == "NVD"]
    assert len(nvd_findings) == 1
    (na,) = nvd_findings
    assert sorted(na.hosts) == ["10.0.0.12:21", "10.0.0.12:22"]
    lines = na.observed.splitlines()
    assert lines[0] == "Not assessed: NVD did not answer for 2 of 2 services with a version"
    assert any(f"vsftpd 2.3.4: {OFFLINE} used, 2 title matches" in x for x in lines)
    assert any("OpenSSH 8.9p1: CVEs not checked: NVD not reachable" in x for x in lines)
    titles = [f.title for f in intel.findings if f.status is Status.NOT_ASSESSED]
    assert len(titles) == len(set(titles))


# 4. Bodies at exactly the size limit


class Chunky(io.RawIOBase):
    """A stream that hands out at most `step` bytes per read, like a socket."""

    def __init__(self, data: bytes, step: int = 1000):
        self.data, self.step = data, step

    def readable(self):
        return True

    def read(self, size=-1):
        size = self.step if size < 0 else min(size, self.step)
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


def test_body_exactly_at_limit_with_nothing_behind_is_complete():
    body, cut = read_capped(io.BytesIO(b"x" * HTTP_BODY_LIMIT))
    assert len(body) == HTTP_BODY_LIMIT and not cut


def test_body_exactly_at_limit_with_more_behind_is_cut():
    body, cut = read_capped(io.BytesIO(b"x" * HTTP_BODY_LIMIT + b"more"))
    assert len(body) == HTTP_BODY_LIMIT and cut


def test_capped_read_collects_short_reads():
    body, cut = read_capped(Chunky(b"y" * 5000), limit=5000)
    assert body == b"y" * 5000 and not cut
    body, cut = read_capped(Chunky(b"y" * 5001), limit=5000)
    assert len(body) == 5000 and cut
    body, cut = read_capped(Chunky(b"short"), limit=5000)
    assert body == b"short" and not cut


def test_cut_index_list_drops_the_partial_name():
    root = b'{"name":"n1","cluster_name":"c","version":{"number":"8.12.0"}}'
    ctx = FakeContext(
        http={
            "http://10.0.0.40:9200/": cb.HttpResult(200, root),
            "http://10.0.0.40:9200/_cat/indices?h=index": cb.HttpResult(
                200, b"logs\ncustomers\ncust", truncated=True
            ),
        }
    )
    host = es_host()
    (finding,) = asyncio.run(
        ElasticsearchUnauthenticated().run(ctx, host, ElasticsearchUnauthenticated().ports(host))
    )
    assert "customers, logs" in finding.observed and "cust " not in finding.observed
    assert "list cut at the size limit" in finding.observed


# 5. Version in one place


def test_version_comes_from_the_package():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert "version" not in project and "version" in project["dynamic"]
    assert USER_AGENT.endswith(f"/{__version__}")
    config = (ROOT / "config" / "portgoblin.toml").read_text().lower()
    assert "user_agent" not in config and __version__ not in config
