"""--json and --html: ProbeGoblin's layout, IDs that match --save, stable check keys,
OK and NOT ASSESSED results, masking, and a safe offline HTML page."""

import base64
import hashlib
import json
import re

from test_estate import host, lab_report, other, port, ssh_finding

from portgoblin import __version__
from portgoblin.core.models import (
    ORDER,
    Finding,
    Report,
    ScanResult,
    Status,
    VersionCve,
    VersionRow,
)
from portgoblin.output import export, terminal

SHARED_KEYS = ["tool", "version", "schema", "generated", "levels"]
FINDING_KEYS = [
    "finding_id",
    "title",
    "status",
    "affected_url",
    "observed",
    "expected",
    "why_it_matters",
    "remediation",
    "reproduce",
    "manual_steps",
    "references",
    "check",
    "prefix",
    "hosts",
    "port",
    "protocol",
    "service",
    "cves",
    "markdown",
]


def document(report):
    return json.loads(export.to_json(report))


def every_finding(doc):
    for target in doc["targets"]:
        for module in target["modules"]:
            yield from module["findings"]
    yield from doc["findings"]


def saved_ids(report):
    """Each finding ID shown in the --save text, with its title."""
    text = terminal.report_text(report)
    return set(re.findall(r"\b([A-Z]+-\d{3})\s{2}([A-Z][^\n]*?)\s{2,}", text))


# Layout


def test_top_level_keys_in_order():
    doc = document(lab_report())
    assert list(doc)[:5] == SHARED_KEYS
    assert list(doc) == [
        *SHARED_KEYS,
        "mode",
        "scope",
        "excluded",
        "max_rate",
        "targets",
        "findings",
        "options",
        "ipv6_not_scanned",
        "comparison",
    ]
    assert doc["max_rate"] is None
    assert document(lab_report(max_rate=50))["max_rate"] == 50
    assert doc["tool"] == "PortGoblin" and doc["version"] == __version__ and doc["schema"] == 1
    assert doc["levels"] == [s.value for s in ORDER]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00", doc["generated"])
    assert doc["mode"] == "external"


def test_one_target_per_host_with_ports_and_modules():
    doc = document(lab_report())
    targets = {t["host"]: t for t in doc["targets"]}
    assert list(targets) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    third = targets["10.0.0.3"]
    assert list(third) == [
        "target",
        "host",
        "ips",
        "hostnames",
        "skipped_reason",
        "counts",
        "ports",
        "modules",
    ]
    assert third["ips"] == ["10.0.0.3"] and third["skipped_reason"] is None
    assert third["counts"] == {"medium": 2}
    assert third["ports"][0] == {
        "protocol": "tcp",
        "portid": 21,
        "state": "open",
        "service": {"name": "ftp", "product": "vsftpd", "version": "3.0.5", "cpes": []},
        "title": None,
        "server": None,
    }
    assert [m["module"] for m in third["modules"]] == ["FTP", "SSH"]
    assert all(list(m) == ["module", "findings", "tables"] for m in third["modules"])


def test_finding_fields_exactly():
    doc = document(lab_report())
    for finding in every_finding(doc):
        assert list(finding) == FINDING_KEYS
    ssh = next(f for f in every_finding(doc) if f["affected_url"] == "10.0.0.3:22")
    assert ssh["finding_id"] == "SSH-001" and ssh["status"] == "medium"
    assert ssh["observed"].startswith("1. MEDIUM SSH 1024-bit")  # this host's own lines
    assert ssh["hosts"] == ["10.0.0.1:22", "10.0.0.2:22", "10.0.0.3:22"]
    assert ssh["reproduce"][0] == "nmap -Pn -sV --script ssh2-enum-algos -p 22 10.0.0.3"
    assert (ssh["port"], ssh["protocol"], ssh["service"]) == (22, "tcp", "OpenSSH 9.6p1")
    assert ssh["expected"] is None and ssh["cves"] == []


# IDs match --save


def test_ids_match_the_saved_text_for_several_hosts():
    report = lab_report()
    exported = {(f["finding_id"], f["title"]) for f in every_finding(document(report))}
    assert exported == saved_ids(report)


def test_ids_match_the_saved_text_for_one_host():
    """One host with one title at two levels: one finding, one ID, each port's own level."""
    one = host("10.0.0.9", port(22), port(2222))
    findings = [
        ssh_finding("10.0.0.9", Status.MEDIUM, ["1. MEDIUM x: y"]),
        Finding(
            prefix="SSH",
            check="ssh-algorithms",
            title="Weak SSH algorithms offered",
            status=Status.LOW,
            hosts=["10.0.0.9:2222"],
            observed="10.0.0.9:2222: 1. LOW a: b",
            why_it_matters="Weak.",
            reproduce=["nmap -Pn -sV --script ssh2-enum-algos -p 2222 10.0.0.9"],
        ),
    ]
    report = lab_report(findings, hosts=[one])
    exported = [(f["finding_id"], f["affected_url"]) for f in every_finding(document(report))]
    assert exported == [("SSH-001", "10.0.0.9:22"), ("SSH-001", "10.0.0.9:2222")]
    text = terminal.report_text(report)
    assert "SSH-002" not in text
    assert "10.0.0.9:22 (MEDIUM), 10.0.0.9:2222 (LOW)" in text


# Stable check keys


def test_check_keys_never_hold_a_host_port_or_version():
    ver = Finding(
        prefix="VER",
        check="version-intelligence",
        title="OpenSSH 8.9p1: KEV-listed CVE",
        status=Status.HIGH,
        hosts=["10.0.0.1:22"],
        observed="10.0.0.1:22: OpenSSH 8.9p1",
        why_it_matters="Known exploited.",
    )
    eol = Finding(
        prefix="EOL",
        check="end-of-life",
        title="End-of-life software",
        status=Status.MEDIUM,
        hosts=["10.0.0.2:6379"],
        why_it_matters="Unsupported.",
    )
    doc = document(lab_report([*lab_report().findings, ver, eol]))
    keys = {f["check"] for f in every_finding(doc)}
    assert "version-intelligence/kev-or-metasploit" in keys
    assert "end-of-life/end-of-life-software" in keys
    assert "ssh-algorithms/weak-ssh-algorithms-offered" in keys
    for key in keys:
        assert not re.search(r"\d+\.\d+|10-0-0|:\d+", key), key


# CVE details


def test_cve_details_for_version_findings():
    row = VersionRow(
        target="10.0.0.1:22",
        service="OpenSSH 8.9p1",
        cves=[
            VersionCve(
                cve_id="CVE-2024-6387",
                cvss=8.1,
                cvss_label="8.1 (v3.1)",
                kev=True,
                epss=0.9,
                exploits=["51234 OpenSSH regreSSHion"],
                metasploit=["exploit/linux/ssh/regresshion"],
            )
        ],
    )
    ver = Finding(
        prefix="VER",
        check="version-intelligence",
        title="OpenSSH 8.9p1: KEV-listed CVE",
        status=Status.HIGH,
        hosts=["10.0.0.1:22"],
        why_it_matters="Known exploited.",
    )
    report = lab_report([*lab_report().findings, ver], intel_run=True, version_rows=[row])
    doc = document(report)
    finding = next(f for f in every_finding(doc) if f["prefix"] == "VER")
    assert finding["cves"] == [
        {
            "cve": "CVE-2024-6387",
            "cvss": 8.1,
            "epss": 0.9,
            "kev": True,
            "exploitdb": ["51234"],
            "metasploit": ["exploit/linux/ssh/regresshion"],
        }
    ]
    target = next(t for t in doc["targets"] if t["host"] == "10.0.0.1")
    (module,) = [m for m in target["modules"] if m["module"] == "VER"]
    assert module["tables"][0]["title"] == "Vulnerable versions"
    assert module["tables"][0]["rows"][0][:4] == ["10.0.0.1:22", "OpenSSH 8.9p1", "HIGH", "1"]


# OK, NOT ASSESSED, skipped hosts and run-wide results


def test_ok_and_not_assessed_are_included():
    findings = [
        *lab_report().findings,
        other("TLS", "Legacy SSL or TLS protocols offered", "10.0.0.3", Status.OK, number=8443),
        Finding(
            prefix="VER",
            check="intelligence",
            title="CISA KEV",
            status=Status.NOT_ASSESSED,
            observed="Not assessed: could not load (offline)",
            why_it_matters="Missing.",
        ),
    ]
    doc = document(lab_report(findings))
    statuses = {f["status"] for f in every_finding(doc)}
    assert {"ok", "not_assessed"} <= statuses
    (run_wide,) = doc["findings"]
    assert run_wide["title"] == "CISA KEV" and run_wide["affected_url"] == ""
    assert run_wide["check"] == "intelligence/cisa-kev"


def test_skipped_and_excluded_hosts():
    down = host("10.0.0.7")
    down.status = "down"
    hosts = [*lab_report().scan.hosts.values(), down]
    report = lab_report(
        hosts=hosts, mode="internal", scope_ips=["10.0.0.1", "10.0.0.8"], excluded_ips=["10.0.0.9"]
    )
    doc = document(report)
    reasons = {t["host"]: t["skipped_reason"] for t in doc["targets"]}
    assert reasons["10.0.0.7"] == "no reply to host discovery"
    assert reasons["10.0.0.8"] == "no reply to host discovery"
    assert reasons["10.0.0.9"] == "excluded (--exclude)"
    assert doc["scope"] == ["10.0.0.1", "10.0.0.8"] and doc["excluded"] == ["10.0.0.9"]


# Masking


def test_masked_exactly_as_the_saved_text(monkeypatch):
    key = "nvd-key-0123456789abcdef"
    monkeypatch.setenv("NVD_API_KEY", key)
    leaky = other("FTP", "Anonymous FTP login allowed", "10.0.0.3", Status.MEDIUM, key, 21)
    report = lab_report([*lab_report().findings[:3], leaky])
    for text in (terminal.report_text(report), export.to_json(report)):
        assert key not in text and "<masked>" in text
    page = export.to_html(report)
    assert key not in page and "&lt;masked&gt;" in page


# HTML


def test_html_is_offline_and_escapes_host_text():
    hostile = other("FTP", "Anonymous FTP login allowed", "10.0.0.3", Status.MEDIUM, "<b>x</b>", 21)
    report = lab_report([*lab_report().findings[:3], hostile])
    page = export.to_html(report)
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page
    # Nothing is loaded from elsewhere: the page opens offline.
    assert not re.search(r'<(script|link|img)[^>]+(src|href)="https?:', page)
    digest = base64.b64encode(hashlib.sha256(export.SCRIPT.encode()).digest()).decode()
    assert f"script-src 'sha256-{digest}'" in page
    assert 'data-view="finding"' in page and "Findings across 3 hosts" in page
    assert "SSH-001" in page and "By host" in page


def test_html_for_one_host_has_no_views():
    one = host("10.0.0.9", port(22))
    report = lab_report([ssh_finding("10.0.0.9", Status.LOW, ["1. LOW a: b"])], hosts=[one])
    page = export.to_html(report)
    assert 'data-view="finding"' not in page and "SSH-001" in page


def test_empty_report_exports():
    report = Report(source="import", scan=ScanResult())
    doc = document(report)
    assert doc["targets"] == [] and doc["findings"] == []
    assert export.to_html(report).startswith("<!DOCTYPE html>")
