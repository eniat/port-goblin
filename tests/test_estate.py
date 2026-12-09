"""The multi-host layout: grouping across hosts, run-wide IDs, shared infrastructure, the
many-host fallback, and single-host runs left as they were."""

import base64
import hashlib
import io
import re

from rich.console import Console

from portgoblin.analysis.estate import (
    build_estate,
    build_findings,
    find_shared,
    hosts_with_ports,
    ip_ranges,
    is_multi_host,
    quiet_hosts,
)
from portgoblin.core.models import Finding, Host, Port, Report, ScanResult, Script, Service, Status
from portgoblin.core.nmap_parser import parse_xml_text
from portgoblin.output import terminal


def port(number, name="ssh", product="OpenSSH", version="9.6p1", scripts=(), protocol="tcp"):
    return Port(
        protocol=protocol,
        portid=number,
        state="open",
        service=Service(name=name, product=product, version=version),
        scripts=list(scripts),
    )


def host(address, *ports, names=()):
    return Host(
        address=address,
        status="up",
        status_reason="syn-ack",
        ports=list(ports),
        hostnames=list(names),
        user_hostnames=list(names),
    )


def ssh_finding(address, status, lines):
    target = f"{address}:22"
    return Finding(
        prefix="SSH",
        check="ssh-algorithms",
        title="Weak SSH algorithms offered",
        status=status,
        hosts=[target],
        observed="\n".join(f"{target}: {line}" for line in lines),
        why_it_matters="Weak algorithms.",
        remediation="Remove them.",
        reproduce=[
            f"nmap -Pn -sV --script ssh2-enum-algos -p 22 {address}",
            f"ssh -vv {address} -p 22  (shows offers)",
        ],
    )


def other(prefix, title, address, status, observed="x", number=443):
    return Finding(
        prefix=prefix,
        check=prefix.lower(),
        title=title,
        status=status,
        hosts=[f"{address}:{number}"],
        observed=f"{address}:{number}: {observed}",
        why_it_matters="Because.",
        reproduce=[f"nmap -Pn -sV -p {number} {address}"],
    )


LOW = ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"]
MEDIUM = ["1. MEDIUM SSH 1024-bit group key exchange offered: diffie-hellman-group1-sha1"]


def lab_report(findings=None, hosts=None, **kwargs):
    hosts = hosts or [
        host("10.0.0.1", port(22), port(443, "https", "nginx", "1.24.0")),
        host("10.0.0.2", port(22), port(443, "https", "nginx", "1.24.0")),
        host("10.0.0.3", port(22), port(21, "ftp", "vsftpd", "3.0.5")),
    ]
    if findings is None:
        findings = [
            ssh_finding("10.0.0.1", Status.LOW, LOW),
            ssh_finding("10.0.0.2", Status.LOW, LOW),
            ssh_finding("10.0.0.3", Status.MEDIUM, MEDIUM),
            other("FTP", "Anonymous FTP login allowed", "10.0.0.3", Status.MEDIUM, number=21),
            other("TLS", "TLS 1.0 offered", "10.0.0.1", Status.LOW, "TLSv1.0 accepted"),
            other("TLS", "TLS 1.0 offered", "10.0.0.2", Status.LOW, "TLSv1.0 accepted"),
        ]
    return Report(
        source="scan",
        mode=kwargs.pop("mode", "external"),
        scan=ScanResult(hosts={h.address: h for h in hosts}),
        findings=findings,
        checks_run=True,
        **kwargs,
    )


def text(report, width=120, verbose=False):
    buffer = io.StringIO()
    console = Console(file=buffer, width=width, color_system=None, highlight=False)
    terminal.render_report(console, report, verbose)
    return buffer.getvalue()


# Grouping across hosts


def test_one_finding_per_title_at_the_worst_level_with_each_hosts_own_level():
    items = {f.title: f for f in build_findings(lab_report())}
    ssh = items["Weak SSH algorithms offered"]
    assert ssh.status is Status.MEDIUM
    assert ssh.addresses == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert ssh.status_for("10.0.0.1") is Status.LOW
    assert ssh.status_for("10.0.0.3") is Status.MEDIUM
    assert not ssh.same_result
    clusters = ssh.clusters()
    assert [len(c) for c in clusters] == [1, 2]  # worst first
    assert clusters[1][0].observed == LOW  # host:port prefix removed
    assert items["TLS 1.0 offered"].same_result


def test_entries_keep_their_own_reproduce_commands_and_protocol():
    ssh = next(f for f in build_findings(lab_report()) if f.prefix == "SSH")
    entry = next(e for e in ssh.entries if e.address == "10.0.0.2")
    assert entry.label == "10.0.0.2:22/tcp"
    assert entry.reproduce[0].endswith(" 10.0.0.2")


def test_findings_across_hosts_section():
    out = text(lab_report())
    assert "Findings across 3 hosts" in out
    assert "MEDIUM   SSH-001  Weak SSH algorithms offered   3 of 3 hosts" in out
    assert "LOW   TLS-001  TLS 1.0 offered   2 of 3 hosts, same result" in out
    assert "2 hosts at LOW, same result" in out
    # One line per host when the result is the same, the shared command once.
    assert "10.0.0.1:22/tcp  nmap -Pn -sV --script ssh2-enum-algos -p 22 10.0.0.1" in out
    assert "ssh -vv <host> -p 22  (shows offers)" in out
    # A finding on one host reads like a normal finding.
    assert "MEDIUM   FTP-001  Anonymous FTP login allowed   1 of 3 hosts" in out
    assert "    10.0.0.3:21/tcp\n" in out


def test_findings_order_worst_first_then_most_hosts():
    estate = build_estate(lab_report())
    assert [f.title for f in estate.listed] == [
        "Weak SSH algorithms offered",
        "Anonymous FTP login allowed",
        "TLS 1.0 offered",
    ]


# Run-wide IDs


def test_ids_are_numbered_across_the_run_by_prefix_and_title():
    findings = [
        ssh_finding("10.0.0.1", Status.LOW, LOW),
        ssh_finding("10.0.0.3", Status.MEDIUM, MEDIUM),
        other("SSH", "SSH none cipher offered", "10.0.0.2", Status.HIGH, number=22),
        other("SSH", "Weak SSH algorithms offered", "10.0.0.2", Status.OK, number=22),
    ]
    items = build_findings(lab_report(findings))
    ids = {(f.title, f.bucket): f.finding_id for f in items}
    assert ids[("SSH none cipher offered", "finding")] == "SSH-001"
    # Same ID on every host, whatever the level there.
    assert ids[("Weak SSH algorithms offered", "finding")] == "SSH-002"
    # An OK result with the same title is a passed check, numbered apart.
    assert ids[("Weak SSH algorithms offered", "ok")] == "SSH-003"
    out = text(lab_report(findings))
    assert "SSH-002 LOW" in out and "SSH-002 MED" in out


# Overview grid


def test_overview_grid_has_a_badge_per_host_and_counts_under_it():
    out = text(lab_report())
    head = next(line for line in out.splitlines() if line.strip().startswith("ID"))
    assert "10.0.0.1" in head and "10.0.0.3" in head
    row = next(line for line in out.splitlines() if "SSH-001" in line and "LOW" in line)
    assert row.split()[-3:] == ["LOW", "LOW", "MED"]
    ftp = next(line for line in out.splitlines() if line.strip().startswith("FTP-001"))
    assert ftp.split()[-3:] == ["·", "·", "MED"]
    assert "Manual checks" in out and "Not assessed" in out and "Open TCP/UDP" in out


def test_narrow_terminal_numbers_the_host_columns():
    out = text(lab_report(), width=64)
    assert "1 = 10.0.0.1" in out and "3 = 10.0.0.3" in out
    head = next(line for line in out.splitlines() if line.strip().startswith("ID"))
    assert head.split()[-3:] == ["1", "2", "3"]


def test_many_hosts_fall_back_to_counts_and_results_by_host():
    hosts = [host(f"10.0.1.{n}", port(22)) for n in range(1, 15)]
    findings = [ssh_finding(h.address, Status.LOW, LOW) for h in hosts]
    out = text(lab_report(findings, hosts))
    head = next(line for line in out.splitlines() if line.strip().startswith("ID"))
    assert head.split() == ["ID", "Finding", "Hosts", "Worst"]
    assert "SSH-001   Weak SSH algorithms offered      14" in out
    assert "Results by host" in out
    assert "10.0.1.14" not in head


def test_hosts_without_open_ports_and_skipped_hosts_are_listed_under_the_grid():
    report = lab_report(
        scope_ips=["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.7"],
        excluded_ips=["10.0.0.9"],
    )
    out = text(report)
    assert "No open ports    10.0.0.4-5, 10.0.0.7 (-Pn: down, or filtering every port)" in out
    assert "Down or skipped  10.0.0.9 (excluded (--exclude))" in out
    internal = lab_report(
        mode="internal", scope_ips=["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.8"]
    )
    quiet = quiet_hosts(internal, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    assert quiet.down == [("10.0.0.8", "no reply to host discovery")]


def test_ip_ranges():
    assert ip_ranges(["10.0.0.3", "10.0.0.1", "10.0.0.2", "10.0.1.9"]) == "10.0.0.1-3, 10.0.1.9"


# Shared infrastructure


def cert(fingerprint):
    return Script(
        script_id="ssl-cert",
        output="Subject: commonName=web.example/organizationName=Example\n"
        "Issuer: commonName=CA\nNot valid before: 2026-01-01T00:00:00\n"
        "Not valid after:  2027-01-01T00:00:00",
        fingerprints=[fingerprint],
    )


def hostkey(fingerprint):
    return Script(script_id="ssh-hostkey", output="", fingerprints=[fingerprint])


def test_hosts_sharing_a_certificate_or_ssh_key_are_grouped():
    shared = [
        host("10.0.0.1", port(22, scripts=[hostkey("ED25519 SHA256:aaa")])),
        host("10.0.0.2", port(8443, "https", "nginx", "1.24", [cert("SHA256:AB")])),
        host("10.0.0.3", port(443, "https", "nginx", "1.24", [cert("SHA256:AB")])),
        host("10.0.0.4", port(2222, scripts=[hostkey("ED25519 SHA256:aaa")])),
        host("10.0.0.5", port(443, "https", "nginx", "1.24", [cert("SHA256:CD")])),
    ]
    groups = find_shared(lab_report([], shared), shared)
    assert [g.addresses for g in groups] == [["10.0.0.1", "10.0.0.4"], ["10.0.0.2", "10.0.0.3"]]
    reason = groups[1].reasons[0][0]
    # Linked by the certificate even though it is on different ports.
    assert reason.startswith("Same TLS certificate: 8443/tcp, 443/tcp, SHA256:AB")
    assert groups[1].certificates


def test_the_same_product_alone_does_not_group_hosts():
    hosts = [host("10.0.0.1", port(22)), host("10.0.0.2", port(22))]
    assert find_shared(lab_report([], hosts), hosts) == []


def test_the_same_services_on_every_port_group_hosts_and_print_the_table_once():
    hosts = [
        host("10.0.0.1", port(22), port(443, "https", "nginx", "1.24.0")),
        host("10.0.0.2", port(22), port(443, "https", "nginx", "1.24.0")),
        host("10.0.0.3", port(22), port(443, "https", "nginx", "1.25.0")),
    ]
    report = lab_report([], hosts)
    groups = find_shared(report, hosts)
    assert len(groups) == 1 and groups[0].addresses == ["10.0.0.1", "10.0.0.2"]
    assert groups[0].same_services
    out = text(report)
    assert "Shared infrastructure   1 group" in out
    assert len(re.findall(r"Services +see Group 1", out)) == 2
    assert out.count("nginx 1.24.0") == 1


def test_a_scope_hostname_resolving_to_several_hosts_groups_them():
    hosts = [
        host("10.0.0.1", port(22), names=["app.example"]),
        host("10.0.0.2", port(80, "http", "Apache", "2.4"), names=["app.example"]),
    ]
    report = lab_report(
        [], hosts, hostnames={"10.0.0.1": ["app.example"], "10.0.0.2": ["app.example"]}
    )
    groups = find_shared(report, hosts)
    assert groups[0].reasons[0][0] == "Same hostname: app.example resolves to them"


def test_ssh_host_keys_are_read_from_text_output_when_xml_had_none():
    output = "\n  256 37:4d:74:77:6e:22:a2:29:9b:d0:7d:ca:20:ab:8b:59 (ED25519)"
    hosts = [
        host("10.0.0.1", port(22, scripts=[Script(script_id="ssh-hostkey", output=output)])),
        host("10.0.0.2", port(22, scripts=[Script(script_id="ssh-hostkey", output=output)])),
    ]
    assert find_shared(lab_report([], hosts), hosts)[0].addresses == ["10.0.0.1", "10.0.0.2"]


def test_fingerprints_are_read_from_nmap_xml():
    der = b"certificate bytes"
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.b64encode(der).decode() + "\n-----END"
    key = base64.b64encode(b"ssh key blob").decode()
    xml = (
        '<nmaprun><host><status state="up" reason="syn-ack"/>'
        '<address addr="10.0.0.1" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/>'
        f'<script id="ssl-cert" output="x"><elem key="pem">{pem}</elem></script></port>'
        '<port protocol="tcp" portid="22"><state state="open"/>'
        '<script id="ssh-hostkey" output="y"><table><elem key="type">ssh-ed25519</elem>'
        f'<elem key="key">{key}</elem></table></script></port>'
        "</ports></host></nmaprun>"
    )
    parsed = parse_xml_text(xml).hosts["10.0.0.1"]
    digest = hashlib.sha256(der).hexdigest().upper()
    assert parsed.port("tcp", 443).scripts[0].fingerprints == [
        "SHA256:" + ":".join(digest[i : i + 2] for i in range(0, 64, 2))
    ]
    expected = base64.b64encode(hashlib.sha256(b"ssh key blob").digest()).decode().rstrip("=")
    assert parsed.port("tcp", 22).scripts[0].fingerprints == [f"ED25519 SHA256:{expected}"]


# Single host runs and the switch


def test_one_host_with_open_ports_keeps_the_single_host_layout():
    hosts = [host("10.0.0.1", port(22)), Host(address="10.0.0.2", status="up")]
    report = lab_report([ssh_finding("10.0.0.1", Status.LOW, LOW)], hosts)
    assert not is_multi_host(report)
    out = text(report)
    assert "Quick wins" in out and "Overview" not in out
    assert "LOW   SSH-001  Weak SSH algorithms offered (1 host)" in out


def test_two_hosts_with_open_ports_switch_to_the_multi_host_layout():
    report = lab_report()
    assert is_multi_host(report)
    assert len(hosts_with_ports(report)) == 3
    out = text(report)
    assert "Overview" in out and "Quick wins" not in out
    assert out.index("Overview") < out.index("Findings across") < out.index("Hosts   3")


def test_saved_file_has_the_same_layout_as_the_terminal():
    report = lab_report()
    saved = terminal.report_text(report)
    assert "Overview" in saved and "Findings across 3 hosts" in saved
    assert "\x1b[" not in saved
