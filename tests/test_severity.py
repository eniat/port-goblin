"""The severity scheme: grouping, raised levels, reproduce entries and terminal output."""

import io
from datetime import UTC, datetime
from pathlib import Path

import pytest
from rich.console import Console

from portgoblin.checks import load_checks
from portgoblin.checks.base import Problem, ScriptResults, grouped_finding
from portgoblin.checks.ftp import FtpAnonymous
from portgoblin.checks.nfs import NfsExports, allows_any_host
from portgoblin.checks.tls import TlsCheck, cipher_problems
from portgoblin.core.models import (
    SEVERITIES,
    Finding,
    Host,
    Port,
    Report,
    ScanResult,
    Service,
    Status,
)
from portgoblin.core.nmap_parser import parse_file
from portgoblin.output import terminal

CHECKS = Path(__file__).parent / "fixtures" / "checks"
FIXTURES = sorted(CHECKS.glob("*.xml"))


def results_for(host, ran=()):
    results = ScriptResults()
    for port in host.ports:
        results.ports[port.key] = {s.script_id: s.output for s in port.scripts}
    results.host = {s.script_id: s.output for s in host.scripts}
    results.ran = {s.script_id for p in host.ports for s in p.scripts} | set(results.host)
    results.ran |= set(ran)
    return results


def all_script_findings():
    """Every finding every script check raises on every saved fixture."""
    found = []
    for path in FIXTURES:
        for host in parse_file(path).hosts.values():
            for check in load_checks():
                if not hasattr(check, "evaluate"):
                    continue
                if isinstance(check, TlsCheck):
                    check = TlsCheck(now=datetime(2026, 12, 8, tzinfo=UTC))
                ports = check.ports(host)
                if ports:
                    found += check.evaluate(host, ports, results_for(host, check.scripts))
    return found


def test_every_rated_finding_and_manual_check_has_a_reproduce_entry():
    findings = all_script_findings()
    rated = [f for f in findings if f.status in (*SEVERITIES[:4], Status.MANUAL_CHECK)]
    assert len(rated) > 20
    for finding in rated:
        assert finding.reproduce, (finding.prefix, finding.title)
    for finding in findings:
        if finding.status is Status.MANUAL_CHECK:
            assert finding.manual_steps, finding.title


def test_every_finding_has_a_prefix_and_no_fixed_id():
    for finding in all_script_findings():
        assert finding.prefix and finding.prefix.isupper()
        assert finding.finding_id == ""


def problem(level, title):
    return Problem(level, title, f"{title} detail", f"{title} why", "Fix it.")


def test_a_single_problem_has_the_group_title_and_a_numbered_line():
    single = grouped_finding(
        "TLS",
        "tls",
        "10.0.0.1:443",
        [problem(Status.LOW, "TLS 1.0 offered")],
        "Legacy SSL or TLS protocols offered",
        ["nmap ..."],
    )
    assert single.title == "Legacy SSL or TLS protocols offered"
    assert single.status is Status.LOW
    assert single.observed == "10.0.0.1:443: 1. LOW TLS 1.0 offered: TLS 1.0 offered detail"
    assert single.why_it_matters == "TLS 1.0 offered why"
    assert single.remediation == "Fix it."


def test_several_problems_group_at_the_worst_level_with_numbered_lines():
    grouped = grouped_finding(
        "TLS",
        "tls",
        "10.0.0.1:443",
        [problem(Status.LOW, "TLS 1.0 offered"), problem(Status.HIGH, "SSLv3 offered")],
        "Legacy SSL or TLS protocols offered",
        ["nmap ..."],
        rating="nmap ssl-enum-ciphers least strength C",
    )
    assert grouped.title == "Legacy SSL or TLS protocols offered"
    assert grouped.status is Status.HIGH
    assert grouped.observed.splitlines() == [
        "10.0.0.1:443: 1. HIGH SSLv3 offered: SSLv3 offered detail",
        "10.0.0.1:443: 2. LOW TLS 1.0 offered: TLS 1.0 offered detail",
    ]
    assert grouped.why_it_matters.splitlines() == [
        "SSLv3 offered: SSLv3 offered why",
        "TLS 1.0 offered: TLS 1.0 offered why",
        "Rating: nmap ssl-enum-ciphers least strength C, raised here as HIGH.",
    ]
    assert grouped.remediation == "Fix it."  # the same fix is not repeated per line


TLS_SSLV3 = """
  SSLv3:
    ciphers:
      TLS_RSA_WITH_RC4_128_SHA (rsa 2048) - C
      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - C
    warnings:
      64-bit block cipher 3DES vulnerable to SWEET32 attack
      Broken cipher RC4 is deprecated by RFC 7465
      CBC-mode cipher in SSLv3 (CVE-2014-3566)
  TLSv1.0:
    ciphers:
      TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A
  least strength: C
"""


def tls_host(output):
    port = Port(
        protocol="tcp",
        portid=443,
        state="open",
        service=Service(name="https", tunnel="ssl"),
        scripts=[],
    )
    host = Host(address="10.0.0.9", status="up", ports=[port])
    results = ScriptResults(ports={port.key: {"ssl-enum-ciphers": output}}, ran={"ssl-cert"})
    return host, results


def test_tls_protocols_and_ciphers_group_separately():
    host, results = tls_host(TLS_SSLV3)
    check = TlsCheck(now=datetime(2026, 12, 8, tzinfo=UTC))
    findings = {f.title: f for f in check.evaluate(host, check.ports(host), results)}
    protocols = findings["Legacy SSL or TLS protocols offered"]
    assert protocols.status is Status.HIGH
    # POODLE is SSLv3's own problem, so the CBC warning is on that line and not a cipher one.
    assert "1. HIGH SSLv3 offered: SSLv3 accepted with CBC suites, open to POODLE" in (
        protocols.observed
    )
    assert "2. LOW TLS 1.0 offered" in protocols.observed
    ciphers = findings["Weak TLS cipher suites offered"]
    assert ciphers.status is Status.MEDIUM
    lines = ciphers.observed.splitlines()
    assert [line.split(". ", 1)[1].split(":")[0] for line in lines] == [
        "MEDIUM 64-bit block cipher suites offered",  # same level: nmap's warning order
        "MEDIUM RC4 cipher suites offered",
    ]
    assert "TLS_RSA_WITH_3DES_EDE_CBC_SHA" in lines[0] and "TLS_RSA_WITH_RC4_128_SHA" in lines[1]
    assert ciphers.why_it_matters.endswith(
        "Rating: nmap ssl-enum-ciphers least strength C, raised here as MEDIUM."
    )


@pytest.mark.parametrize(
    ("grade", "level"),
    [("F", Status.HIGH), ("D", Status.MEDIUM), ("E", Status.MEDIUM), ("C", Status.LOW)],
)
def test_cipher_grade_fallback_when_nmap_gives_no_warning(grade, level):
    output = f"""
  TLSv1.2:
    ciphers:
      TLS_RSA_WITH_SOMETHING (rsa 2048) - {grade}
  least strength: {grade}
"""
    (only,), least = cipher_problems(output)
    assert least == grade and only.level is level
    assert only.title == f"Cipher suites graded {grade} by nmap offered"
    assert "TLS_RSA_WITH_SOMETHING" in only.detail


def test_grades_a_and_b_raise_nothing():
    problems, _least = cipher_problems("  TLSv1.2:\n    ciphers:\n  least strength: B\n")
    assert problems == []


def test_nfs_raised_to_high_for_an_export_open_to_any_host():
    assert allows_any_host("*") and allows_any_host("10.0.0.0/8 (everyone)")
    assert not allows_any_host("10.46.200.0/255.255.255.0")
    port = Port(protocol="tcp", portid=111, state="open", service=Service(name="rpcbind"))
    host = Host(address="10.0.0.7", status="up", ports=[port])
    results = ScriptResults(ports={port.key: {"nfs-showmount": "\n  /srv *\n  /home 10.0.0.0/24"}})
    (finding,) = NfsExports().evaluate(host, [port], results)
    assert finding.status is Status.HIGH
    assert "Raised to HIGH because /srv is exported to any host." in finding.why_it_matters


def test_ftp_raised_to_high_when_nmap_marks_writeable():
    output = (
        "Anonymous FTP login allowed (FTP code 230)\n"
        "drwxrwxrwx    2 0        0            4096 Nov 27 12:45 incoming [NSE: writeable]"
    )
    port = Port(protocol="tcp", portid=21, state="open", service=Service(name="ftp"))
    host = Host(address="10.0.0.8", status="up", ports=[port])
    (finding,) = FtpAnonymous().evaluate(
        host, [port], ScriptResults(ports={port.key: {"ftp-anon": output}})
    )
    assert finding.status is Status.HIGH
    assert "Raised to HIGH because nmap marks" in finding.why_it_matters


def make(prefix, title, status, hosts):
    return Finding(
        prefix=prefix,
        check="x",
        title=title,
        status=status,
        hosts=hosts,
        why_it_matters="Why.",
        reproduce=["nmap ..."],
    )


def report():
    host_a = Host(
        address="10.0.0.1",
        status="up",
        status_reason="syn-ack",
        ports=[Port(protocol="tcp", portid=445, state="open")],
    )
    # Only one host has open ports, so the report keeps the single host layout (the
    # multi-host layout is tested in test_estate.py).
    host_b = Host(
        address="10.0.0.2",
        status="up",
        status_reason="syn-ack",
        ports=[Port(protocol="tcp", portid=22, state="closed")],
    )
    findings = [
        make("SMB", "SMB signing not required", Status.MEDIUM, ["10.0.0.1:445"]),
        make("SMB", "SMB null session share listing", Status.HIGH, ["10.0.0.1:445"]),
        make("SSH", "Weak SSH algorithms offered", Status.LOW, ["10.0.0.2:22"]),
        make("RDP", "RDP discloses host and domain names", Status.INFO, ["10.0.0.2:3389"]),
        make("LDAP", "LDAP naming contexts readable", Status.OBSERVATION, ["10.0.0.2:389"]),
        make("SMB", "SMBv1 enabled", Status.OK, ["10.0.0.1:445"]),
    ]
    return Report(
        source="import",
        scan=ScanResult(hosts={"10.0.0.1": host_a, "10.0.0.2": host_b}),
        findings=findings,
        checks_run=True,
    )


def test_report_labels_ids_counts_and_host_columns():
    text = terminal.report_text(report(), width=200)
    assert "ISSUE" not in text
    assert " HIGH   SMB-001  SMB null session share listing" in text
    assert " MEDIUM   SMB-002  SMB signing not required" in text
    assert " LOW   SSH-001  Weak SSH algorithms offered" in text
    assert " INFO   RDP-001  RDP discloses host and domain names" in text
    assert " OBSERVATION   LDAP-001  LDAP naming contexts readable" in text
    assert "Quick wins   1 high | 1 medium | 1 low | 1 info" in text
    assert (
        "Results   0 critical | 1 high | 1 medium | 1 low | 1 info | 0 manual checks | "
        "1 observation | 0 not assessed" in text
    )
    by_host = text[text.index("Results by host") :]
    header = next(line for line in by_host.splitlines() if line.strip().startswith("Host "))
    row = next(line for line in by_host.splitlines() if line.strip().startswith("10.0.0.1 "))
    assert row.split() == ["10.0.0.1", "0", "1", "1", "0", "0", "0", "0", "0"]
    for column in (
        "Critical",
        "High",
        "Medium",
        "Low",
        "Info",
        "Manual Check",
        "Observation",
        "Not Assessed",
    ):
        assert column in header
    assert " Ok " not in header


def test_quick_wins_are_worst_first():
    text = terminal.report_text(report(), width=200)
    order = [text.index(label) for label in (" HIGH ", " MEDIUM ", " LOW ", " INFO ")]
    assert order == sorted(order)


def test_label_styles_match_probegoblin():
    assert terminal.STATUS_STYLE[Status.CRITICAL] == ("CRITICAL", "bold white on dark_red")
    assert terminal.STATUS_STYLE[Status.HIGH] == ("HIGH", "bold white on red3")
    assert terminal.STATUS_STYLE[Status.MEDIUM] == ("MEDIUM", "bold black on dark_orange")
    assert terminal.STATUS_STYLE[Status.LOW] == ("LOW", "bold black on yellow3")
    assert terminal.STATUS_STYLE[Status.INFO] == ("INFO", "bold white on dodger_blue3")
    assert terminal.STATUS_STYLE[Status.MANUAL_CHECK][0] == "MANUAL CHECK"
    buffer = io.StringIO()
    console = Console(file=buffer, force_terminal=True, color_system="truecolor", width=200)
    terminal.render_report(console, report())
    assert "\x1b[" in buffer.getvalue()  # coloured labels on a colour terminal


def test_vulnerable_versions_table_shows_each_rows_level():
    from portgoblin.core.models import VersionCve, VersionRow

    row = VersionRow(
        target="10.0.0.1:22",
        service="OpenSSH 8.9p1",
        cves=[VersionCve(cve_id="CVE-1", cvss=8.1), VersionCve(cve_id="CVE-2", cvss=5.3)],
    )
    assert row.level is Status.HIGH
    assert VersionRow(target="t", service="s", cves=[VersionCve(cve_id="CVE-3")]).level is (
        Status.MANUAL_CHECK
    )
    rep = report()
    rep.intel_run = True
    rep.version_rows = [row]
    text = terminal.report_text(rep, width=200)
    line = next(line for line in text.splitlines() if line.strip().startswith("10.0.0.1:22"))
    assert "OpenSSH 8.9p1" in line and " HIGH " in line
