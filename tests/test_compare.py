"""--compare, --web-targets and IPv6 at pre-flight."""

import json

import pytest
from test_cli import (  # noqa: F401
    as_root,
    isolated,
    offline_intel,
    plain,
    runner,
)
from test_edge import header, title
from test_external import port, scan

from conftest import NMAP_FIXTURES, FakeRunner
from portgoblin import cli
from portgoblin.analysis import compare as comparing
from portgoblin.analysis.compare import CompareError, Earlier
from portgoblin.analysis.services import group_services, web_targets, web_targets_text
from portgoblin.core.models import Finding, PortStates, Report, Status
from portgoblin.core.nmap_parser import parse_file, parse_xml_text
from portgoblin.core.preflight import build_plan
from portgoblin.core.targets import build_target_set, resolve_ipv6
from portgoblin.output import export, terminal

IP = "203.0.113.10"


def finding(title="SMBv1 enabled", check="smb-v1", prefix="SMB", number=445, **kw):
    values = {
        "prefix": prefix,
        "check": check,
        "title": title,
        "status": Status.MEDIUM,
        "hosts": [f"{IP}:{number}"],
        "observed": f"{IP}:{number}: seen",
        "why_it_matters": "why",
    }
    return Finding(**{**values, **kw})


def report(result, *findings, **kw):
    values = {
        "source": "scan",
        "mode": "external",
        "scope_ips": [IP],
        "checks_run": True,
        "intel_run": True,
        "checked": {f"SMB {IP}:445", f"SSH {IP}:22"},
    }
    return Report(scan=result, findings=list(findings), **{**values, **kw})


def closed(result, ports="1-65535", state="closed"):
    """nmap counts the ports it does not list."""
    for host in result.hosts.values():
        host.unlisted = [PortStates(protocol="tcp", state=state, ports=ports)]
    return result


def compare(before, now):
    earlier = Earlier.model_validate(json.loads(export.to_json(before)))
    return comparing.compare(earlier, Earlier.model_validate(export.document(now)), now, "old.json")


def ports_of(comparison):
    return {(c.change, c.target): c.note for c in comparison.ports}


def findings_of(comparison):
    return {(c.change, c.title): c.note for c in comparison.findings}


# Ports


def test_new_closed_and_changed_ports():
    before = report(scan(port(21, "ftp"), port(22, "ssh", "OpenSSH 8.2"), port(80, "http")))
    now = report(closed(scan(port(22, "ssh", "OpenSSH 9.6"), port(80, "http"), port(443, "https"))))
    out = compare(before, now)
    assert ports_of(out) == {
        ("new", f"{IP}:443"): None,
        ("closed", f"{IP}:21"): None,
        ("changed", f"{IP}:22"): None,
    }
    changed = next(c for c in out.ports if c.change == "changed")
    assert (changed.before, changed.after) == ("OpenSSH 8.2", "OpenSSH 9.6")


def test_a_port_that_was_not_scanned_is_not_checked_and_never_fixed():
    before = report(scan(port(445, "microsoft-ds"), port(22, "ssh")), finding())
    now = report(closed(scan(port(22, "ssh")), ports="1-100"))  # 445 was not in the scan
    out = compare(before, now)
    assert ports_of(out) == {("not checked", f"{IP}:445"): "port not scanned"}
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): "port not scanned"}


def test_a_filtered_port_did_not_answer_so_it_is_not_checked():
    before = report(scan(port(445, "microsoft-ds"), port(22, "ssh")), finding())
    out = compare(before, report(closed(scan(port(22, "ssh")), state="filtered")))
    note = "port did not answer (filtered)"
    assert ports_of(out) == {("not checked", f"{IP}:445"): note}
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): note}


def test_a_host_that_did_not_answer_or_left_the_scope_is_not_checked():
    before = report(scan(port(445, "microsoft-ds")), finding())
    silent = closed(scan(), state="filtered")
    silent.hosts[IP].status_reason = "user-set"  # -Pn: up only because it was told so
    out = compare(before, report(silent))
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): "host did not answer"}
    elsewhere = scan(port(22, "ssh"), address="203.0.113.99")
    out = compare(before, report(elsewhere, scope_ips=["203.0.113.99"]))
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): "host not in this scan"}
    assert ports_of(out)[("new", "203.0.113.99:22")] == "host not in the earlier scan"


def test_port_states_nmap_only_counts():
    newer = parse_file(NMAP_FIXTURES / "tcp_all_real.xml").hosts
    host = next(h for h in newer.values() if h.unlisted)
    group = host.unlisted[0]
    assert group.state == "closed" and host.state_of("tcp", 1) == "closed"
    assert host.state_of("udp", 1) is None and host.state_of("tcp", 65000) is None
    # Without the port list, two groups cannot be told apart: neither is guessed.
    old = (
        '<nmaprun version="7.80"><scaninfo type="syn" protocol="tcp" services="1-100"/><host>'
        '<status state="up" reason="reset"/><address addr="10.0.0.1" addrtype="ipv4"/><ports>'
        '<extraports state="closed" count="50"/>{}</ports></host></nmaprun>'
    )
    one = parse_xml_text(old.format("")).hosts["10.0.0.1"]
    assert one.state_of("tcp", 50) == "closed" and one.state_of("tcp", 101) is None
    two = old.format('<extraports state="filtered" count="50"/>')
    assert parse_xml_text(two).hosts["10.0.0.1"].state_of("tcp", 50) is None


# Findings


def test_new_fixed_and_still_present_findings():
    smb = scan(port(445, "microsoft-ds"), port(22, "ssh"))
    ssh = finding("Weak SSH algorithms offered", "ssh-algorithms", "SSH", 22)
    signing = finding("SMB signing weaknesses", "smb-signing")
    out = compare(report(smb, finding(), signing), report(closed(smb), signing, ssh))
    assert findings_of(out) == {
        ("new", "Weak SSH algorithms offered"): None,
        ("fixed", "SMBv1 enabled"): None,
        ("still present", "SMB signing weaknesses"): None,
    }


def test_matching_ignores_the_finding_id_and_a_changed_level_is_said():
    smb = scan(port(445, "microsoft-ds"))
    extra = finding("SMB shares listed without a password", "smb-null-guest", status=Status.HIGH)
    now = report(closed(smb), extra, finding(status=Status.LOW))
    before = report(smb, finding())
    ids = [
        next(f["finding_id"] for t in export.document(r)["targets"] for m in t["modules"]
             for f in m["findings"] if f["title"] == "SMBv1 enabled")
        for r in (before, now)
    ]  # fmt: skip
    assert ids == ["SMB-001", "SMB-002"]
    out = compare(before, now)
    assert findings_of(out)[("still present", "SMBv1 enabled")] == "was MEDIUM"


def test_the_title_decides_when_one_check_raised_several_findings():
    """Version findings share one check key and have the product in the title."""
    web = scan(port(80, "http"))

    def ver(name):
        title = f"{name}: Metasploit module"
        return finding(title, "version-intelligence", "VER", 80, status=Status.HIGH)

    out = compare(
        report(web, ver("Apache httpd 2.4.41"), ver("PHP 7.4.3")),
        report(closed(web), ver("PHP 7.4.3")),
    )
    assert findings_of(out) == {
        ("fixed", "Apache httpd 2.4.41: Metasploit module"): None,
        ("still present", "PHP 7.4.3: Metasploit module"): None,
    }
    # With one each time the key is enough: the same problem in a newer version.
    out = compare(report(web, ver("PHP 7.4.3")), report(closed(web), ver("PHP 7.4.9")))
    assert findings_of(out) == {("still present", "PHP 7.4.9: Metasploit module"): None}


def test_the_same_version_is_never_fixed():
    """The CVE data can change while the service does not."""

    def cache(version):
        item = port(11211, "memcached", "Memcached")
        item.service.version = version
        return scan(item)

    ver = finding("Memcached 1.4.25: Metasploit module", "version-intelligence", "VER", 11211)
    out = compare(report(cache("1.4.25"), ver), report(closed(cache("1.4.25"))))
    assert findings_of(out) == {
        ("not checked", ver.title): "same version, but the CVE or release data changed"
    }
    out = compare(report(cache("1.4.25"), ver), report(closed(cache("1.6.40"))))
    assert findings_of(out) == {("fixed", ver.title): None}


def test_a_check_that_did_not_run_is_not_checked():
    smb = scan(port(445, "microsoft-ds"))
    before = report(smb, finding(), finding("PHP 7.4.3: Metasploit module", "v", "VER"))
    out = compare(before, report(closed(smb), checks_run=False, intel_run=False, checked=set()))
    assert findings_of(out) == {
        ("not checked", "SMBv1 enabled"): "follow-up checks did not run",
        ("not checked", "PHP 7.4.3: Metasploit module"): "version intelligence did not run",
    }
    failed = finding(
        "SMBv1", status=Status.NOT_ASSESSED, observed="Not assessed: smb-protocols timed out"
    )
    out = compare(report(smb, finding()), report(closed(smb), failed))
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): "smb-protocols timed out"}
    out = compare(report(smb, finding()), report(closed(smb), checked=set()))
    assert findings_of(out) == {
        ("not checked", "SMBv1 enabled"): "the check did not run on this port"
    }
    out = compare(report(smb, finding()), report(closed(smb), interrupted=True))
    assert findings_of(out) == {("not checked", "SMBv1 enabled"): "this run was interrupted"}


def test_warnings_when_scopes_or_options_differ():
    result = scan(port(445, "microsoft-ds"))
    same = compare(report(result), report(closed(result)))
    assert same.warnings == []
    before = report(result, scope_ips=[IP, "203.0.113.11"], top_udp=200)
    now = report(closed(result), scope_ips=[IP, "203.0.113.12"], udp_scanned=False)
    text = "\n".join(compare(before, now).warnings)
    assert "not in this scan: 203.0.113.11" in text
    assert "not in the earlier scan: 203.0.113.12" in text
    assert "UDP scan was on, now off" in text


def test_a_file_from_0_1_3_can_be_compared():
    old = json.loads(export.to_json(report(scan(port(445, "microsoft-ds")), finding())))
    old["version"] = "0.1.3"
    for key in ("options", "ipv6_not_scanned", "comparison"):
        del old[key]
    now = report(closed(scan(port(445, "microsoft-ds"))), finding())
    out = comparing.compare(
        Earlier.model_validate(old), Earlier.model_validate(export.document(now)), now, "o"
    )
    assert findings_of(out) == {("still present", "SMBv1 enabled"): None}
    assert any("which options" in w for w in out.warnings)
    assert any("PortGoblin 0.1.3" in w for w in out.warnings)


@pytest.mark.parametrize("text", ["", "{}", "[]", "not json", '{"tool": "ProbeGoblin"}'])
def test_a_file_that_is_not_ours_is_refused(tmp_path, text):
    path = tmp_path / "old.json"
    path.write_text(text)
    with pytest.raises(CompareError):
        comparing.load(path)
    with pytest.raises(CompareError):
        comparing.load(tmp_path / "missing.json")


def test_every_output_carries_the_comparison():
    now = report(closed(scan(port(22, "ssh"))))
    now.comparison = compare(report(scan(port(22, "ssh"), port(445, "smb")), finding()), now)
    text = terminal.report_text(now)
    assert "Compared with an earlier scan" in text and "1 closed" in text and "1 fixed" in text
    data = json.loads(export.to_json(now))["comparison"]
    assert data["findings"][0]["change"] == "fixed" and data["ports"][0]["change"] == "closed"
    page = export.to_html(now)
    assert "Compared with an earlier scan" in page and "SMBv1 enabled" in page
    assert json.loads(export.to_json(report(scan())))["comparison"] is None


def test_a_scan_with_compare_and_web_targets(tmp_path, monkeypatch, as_root):  # noqa: F811
    monkeypatch.setattr(cli, "NmapRunner", lambda *a, **k: FakeRunner())
    first, urls = tmp_path / "first.json", tmp_path / "urls.txt"
    args = ["scan", "10.0.0.1", "--yes", "--no-color"]
    result = runner.invoke(cli.app, [*args, "--json", str(first), "--web-targets", str(urls)])
    assert result.exit_code == 0, result.output
    assert urls.read_text() == "http://10.0.0.1\n"
    assert "1 web target saved to" in plain(result.output)
    result = runner.invoke(cli.app, [*args, "--compare", str(first)])
    assert result.exit_code == 0, result.output
    assert "Ports 0 new | 0 closed | 0 changed | 0 not checked" in plain(result.output)


def test_a_bad_compare_file_stops_before_any_traffic(tmp_path, monkeypatch, as_root):  # noqa: F811
    fake = FakeRunner()
    monkeypatch.setattr(cli, "NmapRunner", lambda *a, **k: fake)
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    result = runner.invoke(cli.app, ["scan", "10.0.0.1", "--yes", "--compare", str(bad)])
    assert result.exit_code == 2 and fake.calls == []


def test_a_resumed_run_keeps_its_compare_file(tmp_path, monkeypatch, as_root):  # noqa: F811
    fake = FakeRunner(interrupt_on="tcp_svc")
    monkeypatch.setattr(cli, "NmapRunner", lambda *a, **k: fake)
    first = tmp_path / "first.json"
    first.write_text(export.to_json(report(scan(port(21, "ftp"), address="10.0.0.1"))))
    args = ["scan", "10.0.0.1", "--yes", "--no-color", "--compare", str(first)]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == cli.EXIT_INTERRUPTED
    first.unlink()
    (run_dir,) = (tmp_path / "data" / "portgoblin" / "runs").iterdir()
    result = runner.invoke(cli.app, ["resume", run_dir.name, "--yes", "--no-color"])
    assert result.exit_code == 0, result.output
    assert "Compared with an earlier scan" in result.output


# Web targets


def test_web_targets_use_scope_hostnames_and_have_no_duplicates():
    web = [
        port(80, "http", scripts=[title("Welcome"), header("nginx/1.24.0")]),
        port(8443, "https"),
        port(22, "ssh"),
        port(8080, "http", state="filtered"),
    ]
    by_ip, _ = web_targets(scan(*web))
    assert [u for u, _ in by_ip] == [f"http://{IP}", f"https://{IP}:8443"]
    both = scan(*web, user_names=["a.example.com", "b.example.com"])
    second = scan(*web, address="203.0.113.11", user_names=["a.example.com"])
    both.hosts.update(second.hosts)
    urls, _ = web_targets(both)
    assert [u for u, _ in urls] == [
        "http://a.example.com",
        "http://b.example.com",
        "https://a.example.com:8443",
        "https://b.example.com:8443",
    ]
    assert web_targets_text(by_ip).splitlines()[:2] == ["# Welcome | nginx/1.24.0", f"http://{IP}"]


def test_a_cdn_address_is_left_out_unless_the_tester_gave_its_hostname():
    web = [port(443, "https", scripts=[header("cloudflare")])]
    assert web_targets(scan(*web)) == ([], [IP])
    urls, left_out = web_targets(scan(*web, user_names=["www.example.com"]))
    assert [u for u, _ in urls] == ["https://www.example.com"] and left_out == []


def test_titles_and_server_headers_in_the_services_list():
    page = port(80, "http", scripts=[title("Welcome"), header("nginx/1.24.0")])
    moved = port(81, "http", scripts=[title("Did not follow redirect to https://x.example/")])
    (web,) = group_services(scan(page, moved))
    assert web.entries == [f"http://{IP}", f"http://{IP}:81"]
    assert web.labels == {f"http://{IP}": "Welcome | nginx/1.24.0"}
    ports = json.loads(export.to_json(report(scan(page))))["targets"][0]["ports"]
    assert (ports[0]["title"], ports[0]["server"]) == ("Welcome", "nginx/1.24.0")


# IPv6


def test_ipv6_is_said_at_pre_flight_and_never_scanned(fake_resolver):
    asked = []

    def v6(name):
        asked.append(name)
        return ["2001:db8::5"] if name == "one.example.test" else []

    ts = build_target_set(
        ["one.example.test", "web.example.test", "10.9.9.9"], [], 100, fake_resolver, v6
    )
    assert sorted(asked) == ["one.example.test", "web.example.test"]
    assert ts.ipv6 == {"one.example.test": ["2001:db8::5"]}
    assert not any(":" in ip for ip in ts.ips)
    options = cli.ScanOptions(mode=cli.Mode.EXTERNAL, rate=100, top_udp=200)
    warnings = build_plan(ts, options, [], True).warnings
    assert any("one.example.test also has an IPv6 address, 2001:db8::5" in w for w in warnings)


def test_ipv6_lookup_skips_ipv4_in_ipv6_form(monkeypatch):
    from portgoblin.core import targets

    answers = [(0, 0, 0, "", (a, 0, 0, 0)) for a in ("::ffff:10.0.0.1", "2001:db8::2")]
    monkeypatch.setattr(targets.socket, "getaddrinfo", lambda *a: answers)
    assert resolve_ipv6("x.example") == ["2001:db8::2"]

    def fail(*args):
        raise OSError("no such name")

    monkeypatch.setattr(targets.socket, "getaddrinfo", fail)
    assert resolve_ipv6("x.example") == []


def test_the_report_says_ipv6_was_not_scanned(tmp_path, monkeypatch, as_root):  # noqa: F811
    monkeypatch.setattr(cli, "NmapRunner", lambda *a, **k: FakeRunner())
    monkeypatch.setattr(cli, "resolve_ipv6", lambda name: ["2001:db8::9"])
    monkeypatch.setattr(
        "portgoblin.core.targets.socket.getaddrinfo", lambda *a: [(0, 0, 0, "", ("10.0.0.1", 0))]
    )
    out = tmp_path / "o.json"
    args = ["scan", "www.example.com", "--yes", "--no-color", "--json", str(out)]
    result = runner.invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert "www.example.com also has an IPv6 address" in plain(result.output)
    assert "IPv6 address not scanned" in result.output
    assert json.loads(out.read_text())["ipv6_not_scanned"] == {"www.example.com": ["2001:db8::9"]}
