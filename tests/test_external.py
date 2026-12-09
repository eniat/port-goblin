"""External test features: exposure and provider findings, scope handling, SNI, --max-rate,
and the fixes found in the multi-host lab run."""

import asyncio
from pathlib import Path

from portgoblin.analysis.external import (
    exposure_findings,
    exposure_for,
    provider_findings,
    provider_from_name,
)
from portgoblin.analysis.services import group_services
from portgoblin.checks.tls import TlsCheck, cipher_problems
from portgoblin.core import nmap_runner as nr
from portgoblin.core.config import Config
from portgoblin.core.engine import Mode, ScanOptions
from portgoblin.core.followup import FollowUpContext, FollowUps, keep_scripts
from portgoblin.core.models import Host, Port, ScanResult, Script, Service, Status
from portgoblin.core.nmap_runner import RunResult
from portgoblin.core.preflight import build_plan, non_public
from portgoblin.core.targets import build_target_set, parse_target


def port(number, name, product=None, protocol="tcp", state="open", scripts=()):
    return Port(
        protocol=protocol,
        portid=number,
        state=state,
        service=Service(name=name, product=product),
        scripts=list(scripts),
    )


def scan(*ports, address="203.0.113.10", names=(), user_names=()):
    host = Host(
        address=address,
        status="up",
        status_reason="syn-ack",
        ports=list(ports),
        hostnames=list(names) + list(user_names),
        user_hostnames=list(user_names),
    )
    return ScanResult(hosts={address: host})


# Exposure


def test_exposure_levels_by_service_product_and_port():
    cases = [
        (port(445, "microsoft-ds"), "File sharing or RPC service exposed to the internet"),
        (port(3389, "ms-wbt-server"), "Remote administration service exposed to the internet"),
        (port(3306, "mysql"), "Database service exposed to the internet"),
        (port(9200, "http", "Elasticsearch REST API"), "Database service exposed to the internet"),
        (port(5432, "tcpwrapped"), "Database service exposed to the internet"),
        (port(2375, "docker"), "Container or orchestration API exposed to the internet"),
        (port(161, "snmp", protocol="udp"), "SNMP exposed to the internet"),
        (port(22, "ssh"), "SSH exposed to the internet"),
    ]
    for case, title in cases:
        assert exposure_for(case).title == title
    assert exposure_for(port(443, "https", "nginx")) is None
    # A web server on a database port number is not a database.
    assert exposure_for(port(3306, "http", "Apache httpd")) is None


def test_exposure_findings_skip_unconfirmed_udp():
    result = scan(
        port(445, "microsoft-ds"),
        port(161, "snmp", protocol="udp", state="open|filtered"),
        port(22, "ssh"),
    )
    found = {(f.title, f.status) for f in exposure_findings(result)}
    assert found == {
        ("File sharing or RPC service exposed to the internet", Status.HIGH),
        ("SSH exposed to the internet", Status.INFO),
    }
    smb = next(f for f in exposure_findings(result) if f.status is Status.HIGH)
    assert smb.prefix == "EXPOSE" and smb.hosts == ["203.0.113.10:445"]
    assert smb.reproduce == ["nmap -Pn -sV -p 445 203.0.113.10"]


# Provider addresses


def test_provider_from_reverse_dns_and_server_header():
    assert provider_from_name("a23-1-2-3.deploy.static.akamaitechnologies.com").name == "Akamai"
    assert provider_from_name("server-1-2-3-4.lhr50.r.cloudfront.net.").name == (
        "Amazon CloudFront"
    )
    assert provider_from_name("mail.client.example") is None
    by_ptr = provider_findings(scan(port(443, "https"), names=["x.akamaitechnologies.com"]))
    assert by_ptr[0].status is Status.OBSERVATION
    assert by_ptr[0].title == "Address may belong to a CDN or hosting provider"
    header = Script(script_id="http-server-header", output="cloudflare")
    by_header = provider_findings(scan(port(443, "https", scripts=[header])))
    assert "Server header cloudflare (Cloudflare)" in by_header[0].observed


def test_the_testers_own_scope_name_is_not_provider_evidence():
    result = scan(port(443, "https"), user_names=["shop.cloudfront.net"])
    assert provider_findings(result) == []


# Scope and pre-flight


def test_urls_in_scope_become_their_hostname():
    parsed = parse_target("https://app.example.com:8443/login?x=1", 10, lambda n: ["203.0.113.7"])
    assert parsed.ips == ["203.0.113.7"] and parsed.hostname == "app.example.com"
    ip = parse_target("http://203.0.113.9/", 10)
    assert ip.ips == ["203.0.113.9"]


def options(mode=Mode.EXTERNAL, max_rate=None):
    return ScanOptions(mode=mode, rate=100, top_udp=200, max_rate=max_rate)


def test_preflight_warns_about_private_and_provider_addresses():
    targets = build_target_set(["10.0.0.1", "8.8.8.8", "1.1.1.1"], [], 100)
    plan = build_plan(targets, options(), [], True, reverse=lambda ips: {"8.8.8.8": "x.fastly.net"})
    text = " ".join(plan.warnings)
    assert "1 target is not a public internet address: 10.0.0.1" in text
    assert "8.8.8.8 reverse DNS x.fastly.net looks like Fastly" in text
    internal = build_plan(targets, options(Mode.INTERNAL), [], True)
    assert internal.warnings == []
    assert non_public(["100.64.0.1", "169.254.1.1", "8.8.8.8"]) == ["100.64.0.1", "169.254.1.1"]


def test_max_rate_reaches_every_nmap_command(tmp_path):
    base = tmp_path / "out"
    commands = [
        nr.discovery_cmd(base, base, None, "30s", 50),
        nr.tcp_all_cmd(base, base, 50, None, "30s", 50),
        nr.tcp_svc_cmd("10.0.0.1", [22], base, None, "30s", 50),
        nr.udp_cmd(base, base, 100, None, "30s", 50),
    ]
    for cmd in commands:
        assert cmd[cmd.index("--max-rate") + 1] == "50"
    assert "--max-rate" not in nr.tcp_all_cmd(base, base, 50, None, "30s")


# SNI and follow-up output kept for the report


def test_tls_check_sends_sni_for_scope_hostnames_and_skips_scan_output():
    check = TlsCheck()
    named = Host(address="203.0.113.5", user_hostnames=["shop.example"])
    assert check.host_args(named) == "tls.servername=shop.example"
    assert check.fresh_scripts(named) == ("ssl-cert", "ssl-enum-ciphers")
    bare = Host(address="203.0.113.6")
    assert check.host_args(bare) is None and check.fresh_scripts(bare) == ()


class SniRunner:
    def __init__(self):
        self.calls = []

    async def run(self, cmd, on_line=None):
        self.calls.append(cmd)
        out = Path(cmd[cmd.index("-oA") + 1])
        out.with_name(out.name + ".xml").write_text(
            '<nmaprun><host><status state="up" reason="user-set"/>'
            '<address addr="203.0.113.5" addrtype="ipv4"/><ports>'
            '<port protocol="tcp" portid="443"><state state="open"/><service name="https"/>'
            '<script id="ssl-cert" output="Subject: commonName=shop.example"/>'
            "</port></ports></host></nmaprun>"
        )
        return RunResult(0, "")


def test_sni_follow_up_reruns_ssl_cert_and_keeps_its_output(tmp_path):
    stale = Script(script_id="ssl-cert", output="Subject: commonName=default")
    https = Port(
        protocol="tcp",
        portid=443,
        state="open",
        service=Service(name="https", tunnel="ssl"),
        scripts=[stale],
        default_scripts=True,
    )
    host = Host(
        address="203.0.113.5",
        status="up",
        status_reason="syn-ack",
        ports=[https],
        user_hostnames=["shop.example"],
    )
    db = {"ssl-cert": {"default", "safe", "discovery"}, "ssl-enum-ciphers": {"intrusive"}}
    runner = SniRunner()
    ctx = FollowUpContext(Config(), True, which=lambda name: None)
    followups = FollowUps(Config(), runner, tmp_path, db, ctx, checks=[TlsCheck()], max_rate=20)
    asyncio.run(followups.run(ScanResult(hosts={host.address: host})))
    cmd = runner.calls[0]
    assert cmd[cmd.index("--script") + 1] == "ssl-cert,ssl-enum-ciphers"
    assert cmd[cmd.index("--script-args") + 1] == "tls.servername=shop.example"
    assert cmd[cmd.index("--max-rate") + 1] == "20"
    assert host.port("tcp", 443).script("ssl-cert").output == "Subject: commonName=shop.example"


def test_keep_scripts_replaces_older_output_of_the_same_script():
    host = Host(address="10.0.0.1", ports=[port(22, "ssh", scripts=[Script(script_id="a")])])
    keep_scripts(host, port(22, "ssh", scripts=[Script(script_id="a", output="new")]))
    assert [s.output for s in host.port("tcp", 22).scripts] == ["new"]


# Fixes from the lab run


def test_a_cipher_warning_repeated_per_protocol_is_one_problem():
    output = (
        "\n  TLSv1.0:\n    ciphers:\n"
        "      TLS_ECDH_anon_WITH_AES_128_CBC_SHA (ecdh_x25519) - F\n"
        "    warnings:\n      Anonymous key exchange, score capped at F\n"
        "  TLSv1.2:\n    ciphers:\n"
        "      TLS_ECDH_anon_WITH_AES_128_CBC_SHA (ecdh_x25519) - F\n"
        "    warnings:\n      Anonymous key exchange, score capped at F\n"
        "  least strength: F"
    )
    problems, least = cipher_problems(output)
    assert [p.title for p in problems] == ["Anonymous key exchange cipher suites offered"]
    assert least == "F"


def test_a_hostname_url_served_from_two_addresses_is_listed_once():
    result = ScanResult()
    for address in ("203.0.113.1", "203.0.113.2"):
        result.hosts[address] = Host(
            address=address,
            status="up",
            ports=[port(443, "https")],
            user_hostnames=["web.example"],
        )
    web = next(g for g in group_services(result) if g.name == "Web")
    assert web.entries == ["https://web.example  (203.0.113.1, 203.0.113.2)"]
