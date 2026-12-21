"""Markdown for reports: the table helper, the Markdown row on version findings, the Copy as
Markdown buttons in the HTML report, and the page's CSP hash."""

import asyncio
import base64
import hashlib
import re

from test_estate import lab_report
from test_intel import scan_result, sources
from test_lookup_failures import FailFor, make_sources, run

from portgoblin.analysis.versions import MARKDOWN_COLUMNS, VersionIntel, markdown_table
from portgoblin.core.models import (
    Finding,
    Host,
    Port,
    Report,
    ScanResult,
    Service,
    Status,
    VersionCve,
    VersionRow,
)
from portgoblin.intelligence.nvd import CpeResult
from portgoblin.output import export, markdown, terminal

HEADER = "| Host | Software | Installed version | Latest version | CVEs |"


def rows_of(table: str) -> list[list[str]]:
    """The body cells of a pipe table, for checking one column at a time."""
    return [
        [cell.strip() for cell in line.strip("|").split(" | ")] for line in table.splitlines()[2:]
    ]


# The helper


def test_markdown_table_escapes_collapses_and_fills_empty_cells():
    out = markdown.table(["A", "B"], [["x", "1|2"], ["y\n  z", ""], ["w", None]])
    assert out.splitlines() == [
        "| A | B |",
        "| --- | --- |",
        "| x | 1\\|2 |",
        "| y z | - |",
        "| w | - |",
    ]


def test_markdown_table_blanks_a_repeated_first_column_when_grouped():
    out = markdown.table(["Group", "Item"], [["a", "1"], ["a", "2"], ["b", "3"]], grouped=True)
    assert out.splitlines()[2:] == ["| a | 1 |", "|   | 2 |", "| b | 3 |"]
    plain = markdown.table(["Group", "Item"], [["a", "1"], ["a", "2"]])
    assert plain.splitlines()[3] == "| a | 2 |"


# The Markdown row on version findings


def test_ver_finding_markdown_lists_every_cve_worst_first(tmp_path):
    result = asyncio.run(VersionIntel(sources(tmp_path)).run(scan_result()))
    ver = next(f for f in result.findings if f.title.startswith("vsftpd 2.3.4:"))
    lines = ver.markdown.splitlines()
    assert lines[0] == HEADER and lines[1] == "| --- | --- | --- | --- | --- |"
    ((host, software, installed, latest, cves),) = rows_of(ver.markdown)
    assert (host, software, installed, latest) == ("10.0.0.12:21/tcp", "vsftpd", "2.3.4", "Unknown")
    row = next(r for r in result.rows if r.target == "10.0.0.12:21")
    scores = {c.cve_id: c.cvss or -1 for c in row.cves}
    listed = cves.split(", ")
    assert set(listed) == set(scores)  # every CVE matched for that version
    assert [scores[c] for c in listed] == sorted(scores.values(), reverse=True)


def test_eol_finding_markdown_says_unsupported_with_the_latest_release(tmp_path):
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
    host = Host(address="127.0.0.1", status="up", status_reason="syn-ack", ports=[port])

    class MappedNvd:
        def lookup(self, cpe, cache_only=False):
            return CpeResult(cpe=cpe, queried="cpe:2.3:a:redis:redis:7.0.15:*:*:*:*:*:*:*")

    src = sources(tmp_path)
    src.nvd = MappedNvd()
    result = asyncio.run(VersionIntel(src).run(ScanResult(hosts={host.address: host})))
    eol = next(f for f in result.findings if f.prefix == "EOL")
    assert rows_of(eol.markdown) == [
        [
            "127.0.0.1:6379/tcp",
            "Redis key-value store",
            "7.0.15",
            "Unsupported (latest 8.12.0)",
            "None known",  # NVD answered, with no CVE for this version
        ]
    ]


def test_a_failed_lookup_never_reads_as_none_known(tmp_path):
    intel = run(make_sources(tmp_path, FailFor("openssh")))
    nvd = next(f for f in intel.findings if f.title == "NVD")
    ((host, software, installed, _latest, cves),) = rows_of(nvd.markdown)
    assert (host, software, cves) == ("10.0.0.12:22/tcp", "OpenSSH", "CVEs not checked")
    assert installed == "8.9p1 Ubuntu 3ubuntu0.6"  # the version as nmap reported it

    offline = run(make_sources(tmp_path / "b", FailFor("vsftpd", status=None)))
    manual = next(f for f in offline.findings if "Exploit-DB title matches" in f.title)
    assert rows_of(manual.markdown)[0][4] == "CVEs not checked"


def test_one_row_per_host_and_the_latest_column():
    def row(target, **kwargs):
        return VersionRow(target=target, service="nginx 1.18.0", product="nginx", **kwargs)

    table = markdown_table(
        [
            row("10.0.0.1:443", version="1.18.0", latest="1.29.4", unsupported=True),
            row("10.0.0.2:443", version="1.18.0", unsupported=True),
            row("10.0.0.3:161/udp", version="1.18.0", latest="1.29.4"),
            row("10.0.0.4:80", cve_lookup="partial"),
            row(
                "10.0.0.5:80",
                version="1.18.0",
                cve_lookup="partial",
                cves=[VersionCve(cve_id="CVE-2021-23017", cvss=7.7, cvss_label="7.7")],
            ),
        ]
    )
    cells = rows_of(table)
    assert [c[0] for c in cells] == [
        "10.0.0.1:443/tcp",
        "10.0.0.2:443/tcp",
        "10.0.0.3:161/udp",
        "10.0.0.4:80/tcp",
        "10.0.0.5:80/tcp",
    ]
    assert [c[3] for c in cells] == [
        "Unsupported (latest 1.29.4)",
        "Unsupported",
        "1.29.4",
        "Unknown",
        "Unknown",
    ]
    assert cells[3][2] == "Unknown" and cells[3][4] == "CVEs not checked"
    assert cells[4][4] == "CVE-2021-23017 (not every CPE checked)"
    assert table.splitlines()[0].split(" | ")[1:4] == MARKDOWN_COLUMNS[1:4]


# Outputs


def ver_report():
    finding = Finding(
        prefix="VER",
        check="version-intelligence",
        title="OpenSSH 8.9p1: KEV-listed CVE",
        status=Status.HIGH,
        hosts=["10.0.0.1:22"],
        observed="10.0.0.1:22: OpenSSH 8.9p1",
        why_it_matters="Known exploited.",
        remediation="Upgrade OpenSSH.\nThen restart sshd.",
        reproduce=["nmap -Pn -sV -p 22 10.0.0.1"],
        markdown=f"{HEADER}\n| --- | --- | --- | --- | --- |\n"
        "| 10.0.0.1:22/tcp | OpenSSH | 8.9p1 | Unknown | CVE-2024-6387 |",
    )
    return lab_report([*lab_report().findings, finding])


def test_markdown_lands_in_json_and_html_but_not_the_terminal():
    report = ver_report()
    text = terminal.report_text(report)
    assert HEADER not in text
    data = export.to_json(report)
    assert '"markdown": "| Host | Software' in data
    page = export.to_html(report)
    assert "<dt>Markdown</dt>" in page
    reproduce, markdown_row = page.index("<dt>Reproduce</dt>"), page.index("<dt>Markdown</dt>")
    assert reproduce < markdown_row  # under Reproduce
    assert "| 10.0.0.1:22/tcp | OpenSSH |" in page


def test_every_html_table_has_copy_as_markdown_outside_its_title():
    page = export.to_html(ver_report())
    heads = re.findall(r'<div class="table-head">(.*?)</div>', page, re.S)
    assert heads and all("Copy as Markdown" in h for h in heads)
    # The title element holds the title only; the button sits beside it.
    assert not re.search(r"<h[24]>[^<]*<(pre|button)", page)
    tables = page.count('<div class="table">')
    assert page.count("Copy as Markdown</button>") >= tables
    assert '<pre class="md hidden">| Port | Service | Version |' in page
    assert '<pre class="md hidden">| ID | Finding | 10.0.0.1 |' in page  # the overview grid


def test_fix_keeps_its_line_breaks():
    page = export.to_html(ver_report())
    assert '<dt>Fix</dt><dd><div class="why">Upgrade OpenSSH.\nThen restart sshd.</div>' in page


def test_csp_hash_matches_the_script():
    digest = base64.b64encode(hashlib.sha256(export.SCRIPT.encode("utf-8")).digest()).decode()
    page = export.to_html(Report(source="import", scan=ScanResult()))
    assert f"script-src 'sha256-{digest}'" in page
    assert f"<script>{export.SCRIPT}</script>" in page
    # After "Copied", a button gets its own label back, not a fixed "Copy".
    assert "b.dataset.label" in export.SCRIPT and "'Copy')" not in export.SCRIPT
