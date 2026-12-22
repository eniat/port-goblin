"""Latest releases from each product's own source, with mocked HTTP: GitHub releases and tags,
tag patterns, moved repositories, checked releases, endoflife.date pre-releases, the data
file's shape, and the Latest cells."""

import asyncio
import re
import tomllib
from datetime import date

import pytest
from test_intel import eol_index, sources

from portgoblin.analysis.versions import VersionIntel, latest_label, markdown_table
from portgoblin.cli import update_latest_sources
from portgoblin.core import datafiles
from portgoblin.core.models import Host, Port, ScanResult, Service, VersionRow
from portgoblin.intelligence.cache import FetchError, JsonCache
from portgoblin.intelligence.eol import EolIndex, is_prerelease
from portgoblin.intelligence.latest import Latest, LatestLookup, outdated, version_key
from portgoblin.intelligence.nvd import CpeResult

OPENSSH = "cpe:2.3:a:openbsd:openssh:8.9p1:*:*:*:*:*:*:*"


class GitHub:
    """Answers api.github.com URLs from a dict of {path: answer}; a missing path is 404."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, url, timeout, headers):
        self.calls.append((url, headers))
        path = url.removeprefix("https://api.github.com/repos/")
        if path not in self.answers:
            raise FetchError("HTTP 404", 404)
        answer = self.answers[path]
        if isinstance(answer, Exception):
            raise answer
        return answer


def lookup(tmp_path, answers, token=""):
    fake = GitHub(answers)
    return LatestLookup(JsonCache(tmp_path, 24), fetch=fake, token=token), fake


def tags(*names):
    return [{"name": n} for n in names]


# GitHub


def test_github_release_found(tmp_path):
    found, fake = lookup(
        tmp_path,
        {
            "openssh/openssh-portable/releases/latest": {
                "tag_name": "V_10_6_P2",
                "published_at": "2026-07-01T10:00:00Z",
                "prerelease": False,
            }
        },
    )
    latest = found.lookup([OPENSSH], None)
    assert (latest.version, latest.date, latest.source) == (
        "10.6p2",
        "2026-07-01",
        "GitHub openssh/openssh-portable",
    )
    assert latest.cell() == "10.6p2 (2026-07-01, GitHub openssh/openssh-portable)"
    assert len(fake.calls) == 1
    # Cached for the cache TTL: a second scan does not ask again.
    found.lookup([OPENSSH], None)
    assert len(fake.calls) == 1


def test_no_release_uses_tags_and_skips_pre_releases_on_every_page(tmp_path):
    """GitHub lists tags by name, so V_10_* can come after a full first page."""
    first = tags(*(f"V_9_{n}_P1" for n in range(100)))
    second = tags("V_10_6_P2", "V_10_7_P1_RC1", "V_10_7_BETA", "V_10_5_P1")
    found, fake = lookup(
        tmp_path,
        {
            "openssh/openssh-portable/tags?per_page=100&page=1": first,
            "openssh/openssh-portable/tags?per_page=100&page=2": second,
        },
    )
    latest = found.lookup([OPENSSH], None)
    assert latest.version == "10.6p2" and latest.date is None
    assert any("page=2" in url for url, _ in fake.calls)


def test_a_pre_release_marked_latest_falls_back_to_tags(tmp_path):
    found, _ = lookup(
        tmp_path,
        {
            "nginx/nginx/releases/latest": {"tag_name": "release-1.31.12", "prerelease": True},
            "nginx/nginx/tags?per_page=100&page=1": tags("release-1.31.11", "release-1.31.10"),
        },
    )
    latest = found.lookup(["cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*"], None)
    assert latest.version == "1.31.11"


# Real tag names from each project (git ls-remote on 2026-12-21), and what they map to.
REAL_TAGS = {
    "openbsd:openssh": (["V_10_6_P2", "V_9_9_P1", "V_10_7_P1_RC1"], "10.6p2"),
    "igor_sysoev:nginx": (["release-1.31.11", "release-1.30.4", "release-0.1.0"], "1.31.11"),
    "apache:http_server": (["2.4.72", "2.4.71", "mpm-merge-1", "post_ajp_proxy"], "2.4.72"),
    "php:php": (["php-8.6.1", "php-8.6.0RC3", "php-8.5.14", "yaf-2.1.0"], "8.6.1"),
    "isc:bind": (["v9.20.32", "v9.21.29", "v9.18.40"], "9.20.32"),
    "lighttpd:lighttpd": (["lighttpd-1.4.85", "lighttpd-1.4.84"], "1.4.85"),
    "pureftpd:pure-ftpd": (["1.0.54", "1.0.53"], "1.0.54"),
}


@pytest.mark.parametrize("key", sorted(REAL_TAGS))
def test_tag_pattern_of_each_github_entry(tmp_path, key):
    entry = datafiles.latest_sources()[key]
    names, expected = REAL_TAGS[key]
    found, _ = lookup(tmp_path, {f"{entry['github']}/tags?per_page=100&page=1": tags(*names)})
    assert found.github(entry).version == expected


def test_every_github_entry_has_a_tested_pattern():
    github = {k for k, v in datafiles.latest_sources().items() if "github" in v}
    assert github == set(REAL_TAGS)


def test_a_moved_repository_gives_unknown(tmp_path):
    found, _ = lookup(tmp_path, {})  # 404 for releases and tags
    latest = found.lookup([OPENSSH], None)
    assert latest.version is None and latest.error == "not found (moved or removed)"
    assert latest.cell() == (
        "Unknown (GitHub openssh/openssh-portable: not found (moved or removed))"
    )
    assert latest.value == "Unknown"


def test_a_rate_limit_gives_unknown_never_an_older_value(tmp_path):
    clock = [1_000_000.0]
    cache = JsonCache(tmp_path, 24, clock=lambda: clock[0])
    ok = GitHub({"openssh/openssh-portable/releases/latest": {"tag_name": "V_10_5_P1"}})
    assert LatestLookup(cache, fetch=ok, token="").lookup([OPENSSH], None).version == "10.5p1"
    clock[0] += 3 * 86400  # the cached answer is now stale
    limited = GitHub({"openssh/openssh-portable/releases/latest": FetchError("HTTP 403", 403)})
    latest = LatestLookup(cache, fetch=limited, token="").lookup([OPENSSH], None)
    assert latest.version is None and latest.error == "HTTP 403"


def test_github_token_is_sent_only_when_set(tmp_path, monkeypatch):
    answer = {"openssh/openssh-portable/releases/latest": {"tag_name": "V_10_6_P2"}}
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    found, fake = lookup(tmp_path / "a", answer, token=None)
    found.lookup([OPENSSH], None)
    assert "Authorization" not in fake.calls[0][1]
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_example")
    found, fake = lookup(tmp_path / "b", answer, token=None)
    found.lookup([OPENSSH], None)
    assert fake.calls[0][1]["Authorization"] == "Bearer ghp_example"


# Other kinds


def test_at_least_is_labelled_or_later(tmp_path):
    found, fake = lookup(tmp_path, {})
    latest = found.lookup(["cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*"], None)
    assert latest.value == "3.0.5 or later" and latest.at_least
    assert latest.cell() == (
        "3.0.5 or later (checked 2026-12-21, https://security.appspot.com/vsftpd.html)"
    )
    assert fake.calls == []  # nothing is fetched for a checked release
    row = VersionRow(target="10.0.0.1:21", service="vsftpd 2.3.4", latest="3.0.5")
    row.latest_at_least = True
    assert latest_label(row) == "3.0.5 or later"


def test_none_and_successor_kinds(tmp_path):
    found, _ = lookup(tmp_path, {})
    iis = found.lookup(["cpe:2.3:a:microsoft:internet_information_services:10.0"], None)
    assert iis.version is None and "Windows" in iis.cell()
    custom = LatestLookup(
        JsonCache(tmp_path, 24),
        fetch=GitHub({}),
        token="",
        sources=lambda: {"isc:dhcp": {"successor": "ISC Kea", "note": "ISC DHCP is EOL"}},
    )
    dhcp = custom.lookup(["cpe:2.3:a:isc:dhcp:4.4.3"], None)
    assert dhcp.value == "Replaced by ISC Kea" and outdated("4.4.3", dhcp) is True


def test_endoflife_alias_and_default(tmp_path):
    found, _ = lookup(tmp_path, {})
    redis = found.lookup(["cpe:2.3:a:redislabs:redis:7.0.15:*:*:*:*:*:*:*"], eol_index())
    assert redis.source == "endoflife.date" and redis.version == "8.12.0"
    assert redis.cell() == "8.12.0 (2026-11-22, endoflife.date)"
    unknown = found.lookup(["cpe:2.3:a:nobody:nothing:1.0:*:*:*:*:*:*:*"], eol_index())
    assert unknown.cell() == "Unknown (no release source)"
    offline = found.lookup(["cpe:2.3:a:redislabs:redis:7.0.15:*:*:*:*:*:*:*"], None)
    assert offline.cell() == "Unknown (endoflife.date: did not answer)"


# endoflife.date pre-releases


def test_endoflife_pre_release_is_skipped():
    products = [
        {
            "name": "thing",
            "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:acme:thing"}],
            "releases": [
                {"name": "3", "releaseDate": "2026-12-01", "latest": {"name": "3.0.0-rc1"}},
                {"name": "2", "releaseDate": "2025-01-01", "latest": {"name": "2.9.1"}},
            ],
        }
    ]
    assert EolIndex(products).latest_for("cpe:2.3:a:acme:thing:2.1") == ("thing", "2.9.1", None)
    assert is_prerelease("3.0.0-rc1") and not is_prerelease("6.3.3-c1205")


# The data file


def test_every_entry_has_one_kind_or_only_a_download_and_github_is_owner_repo():
    raw = tomllib.loads((datafiles.BUNDLED / datafiles.LATEST_SOURCES).read_text())
    kinds = set(datafiles.KINDS)
    for key, entry in raw.items():
        if set(entry) == {"download"}:
            continue  # the latest still comes from endoflife.date
        assert len(kinds & set(entry)) == 1, key
        if "github" in entry:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+", entry["github"]), key
            assert entry["tag"].startswith("^") and entry["tag"].endswith("$"), key
        if "at_least" in entry:
            assert entry["url"].startswith("https://") and date.fromisoformat(entry["checked"])
    assert datafiles.validate_latest_sources(
        (datafiles.BUNDLED / datafiles.LATEST_SOURCES).read_text()
    )


@pytest.mark.parametrize(
    "text",
    [
        '["a:b"]\ngithub = "x/y"\nnone = true\n',
        '["a:b"]\ngithub = "not a repo"\ntag = "^(1)$"\nversion = "{1}"\n',
        '["a:b"]\ngithub = "x/y"\ntag = "^1$"\nversion = "{1}"\n',
        '["a:b"]\nat_least = "1.0"\n',
        '["a:b"]\nnone = true\nlink = "x"\n',
        '["a:b"]\nnote = "x"\n',
    ],
)
def test_bad_entries_are_refused(text):
    with pytest.raises(ValueError):
        datafiles.validate_latest_sources(text)


def test_update_writes_only_a_valid_file(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    datafiles.latest_sources.cache_clear()
    good = '["a:b"]\nnone = true\nnote = "x"\n'
    assert update_latest_sources(5, fetch=lambda url: good).startswith("1 entries")
    assert datafiles.origin(datafiles.LATEST_SOURCES) == "updated"
    assert datafiles.latest_sources()["a:b"] == {"none": True, "note": "x"}
    with pytest.raises(ValueError):
        update_latest_sources(5, fetch=lambda url: '["a:b"]\n')
    assert datafiles.user_copy(datafiles.LATEST_SOURCES).read_text() == good
    datafiles.latest_sources.cache_clear()


# Versions in each vendor's format


def test_version_comparison_in_vendor_formats():
    assert version_key("9.6p1") < version_key("9.9p1") < version_key("10.6p2")
    assert version_key("8.9p1 Ubuntu-3ubuntu0.10") == version_key("8.9p1")
    assert version_key("1.3.9") < version_key("1.3.9g")
    assert outdated("8.9p1 Ubuntu 3ubuntu0.10", Latest("10.6p2")) is True
    assert outdated("2.4.72", Latest("2.4.72")) is False
    assert outdated("3.0.5", Latest("3.0.5", at_least=True)) is None  # maybe newer exists
    assert outdated(None, Latest("1.0")) is None


# In the analysis


def test_latest_comes_from_the_port_s_own_product(tmp_path):
    """Apache httpd with PHP: Latest is Apache's, and an end-of-life PHP names PHP."""
    port = Port(
        protocol="tcp",
        portid=80,
        state="open",
        service=Service(
            name="http",
            product="Apache httpd",
            version="2.4.41",
            cpes=["cpe:/a:apache:http_server:2.4.41", "cpe:/a:php:php:7.4.3"],
        ),
    )
    host = Host(address="10.0.0.5", status="up", ports=[port])
    eol = EolIndex(
        [
            {
                "name": "php",
                "label": "PHP",
                "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:php:php"}],
                "releases": [
                    {
                        "name": "8.6",
                        "releaseDate": "2026-11-20",
                        "isEol": False,
                        "latest": {"name": "8.6.1"},
                    },
                    {
                        "name": "7.4",
                        "releaseDate": "2019-11-28",
                        "isEol": True,
                        "eolFrom": "2022-11-28",
                        "latest": {"name": "7.4.33"},
                    },
                ],
            }
        ]
    )

    class NoCves:
        def lookup(self, cpe, cache_only=False):
            return CpeResult(cpe=cpe, queried=cpe)

    src = sources(tmp_path)
    src.nvd = NoCves()
    src.eol = lambda: eol
    src.latest, _ = lookup(
        tmp_path / "gh",
        {"apache/httpd/tags?per_page=100&page=1": tags("2.4.72", "2.4.71")},
    )
    result = asyncio.run(VersionIntel(src).run(ScanResult(hosts={host.address: host})))
    (row,) = result.rows
    assert row.latest == "2.4.72" and row.latest_cell == "2.4.72 (GitHub apache/httpd)"
    assert row.unsupported is False and row.outdated is True
    assert row.eol.startswith("PHP 7.4 ended")
    (eol_finding,) = [f for f in result.findings if f.prefix == "EOL"]
    cells = eol_finding.markdown.splitlines()[2].split(" | ")
    assert cells[1:4] == ["PHP", "7.4.3", "Unsupported (latest 8.6.1)"]
    assert markdown_table([row]).splitlines()[2].split(" | ")[3] == "2.4.72"


def test_end_of_life_is_checked_when_nvd_did_not_answer(tmp_path):
    from test_lookup_failures import FailFor, make_sources

    port = Port(
        protocol="tcp",
        portid=6379,
        state="open",
        service=Service(
            name="redis",
            product="Redis key-value store",
            version="7.0.15",
            cpes=["cpe:/a:redislabs:redis:7.0.15"],
        ),
    )
    host = Host(address="127.0.0.1", status="up", ports=[port])
    src = make_sources(tmp_path, FailFor("redis", status=None))
    result = asyncio.run(VersionIntel(src).run(ScanResult(hosts={host.address: host})))
    (row,) = result.rows
    assert row.cve_lookup == "failed" and row.eol and row.unsupported
    assert any(f.prefix == "EOL" for f in result.findings)


def test_a_failed_latest_source_is_one_not_assessed_finding(tmp_path):
    src = sources(tmp_path)
    src.latest, _ = lookup(tmp_path / "gh", {})  # GitHub answers 404 for everything
    result = asyncio.run(VersionIntel(src).run(_openssh_scan()))
    (na,) = [f for f in result.findings if f.title == "Latest versions"]
    assert "10.0.0.12:22: OpenSSH 8.9p1: GitHub openssh/openssh-portable: not found" in (
        na.observed
    )
    row = next(r for r in result.rows if r.target == "10.0.0.12:22")
    assert row.latest is None and row.latest_cell.startswith("Unknown (GitHub")


def _openssh_scan():
    from test_intel import scan_result

    return scan_result()


def test_terminal_and_exports_show_the_latest_cell(tmp_path):
    from portgoblin.core.models import Report
    from portgoblin.output import export, terminal

    src = sources(tmp_path)
    src.latest, _ = lookup(
        tmp_path / "gh",
        {
            "openssh/openssh-portable/releases/latest": {
                "tag_name": "V_10_6_P2",
                "published_at": "2026-07-01T00:00:00Z",
            }
        },
    )
    scan = _openssh_scan()
    intel = asyncio.run(VersionIntel(src).run(scan))
    report = Report(
        source="import",
        scan=scan,
        findings=intel.findings,
        intel_run=True,
        version_rows=intel.rows,
    )
    cell = "10.6p2 (2026-07-01, GitHub openssh/openssh-portable)"
    text = re.sub(r"\s+", " ", terminal.report_text(report, width=200))
    assert "Latest" in text and cell in text
    assert cell in export.to_json(report) and cell in export.to_html(report)
