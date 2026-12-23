"""Edge devices, the wider EXPOSE rules, certificate names and the checks for services that
could not be run in the lab. Script output follows nmap's own @output examples."""

import asyncio

import pytest
from test_external import port, scan

from portgoblin.analysis.edge import (
    DEVICES,
    edge_devices,
    edge_findings,
    kev_findings,
    known_exploited,
)
from portgoblin.analysis.external import (
    certificate_name_findings,
    exposure_findings,
    exposure_for,
    external_findings,
    ipv6_findings,
)
from portgoblin.checks import base as cb
from portgoblin.checks.collected import JavaDebugPort, JavaRemoting, NtlmInfo
from portgoblin.checks.kubernetes import EtcdAnonymous, KubeletAnonymous, KubernetesApiAnonymous
from portgoblin.checks.network import DnsRecursion, IkeVpn, ZoneTransferTcp, ZoneTransferUdp
from portgoblin.core.models import Script, Status
from portgoblin.intelligence.kev import parse_kev


def title(text):
    return Script(script_id="http-title", output=text)


def redirect(path):
    return title(f"Did not follow redirect to https://203.0.113.10{path}")


def header(text):
    return Script(script_id="http-server-header", output=text)


def cert(subject="", issuer="", names=""):
    fields = {"Subject": subject, "Issuer": issuer, "Subject Alternative Name": names}
    return Script(script_id="ssl-cert", fields={k: v for k, v in fields.items() if v})


def names(result):
    return [m.device.name for m in edge_devices(result)]


# Edge devices

NO_KEV = parse_kev({"catalogVersion": "2026.12.22", "vulnerabilities": []})
STRONG = {
    "Fortinet FortiGate": [redirect("/remote/login?lang=en")],
    "Citrix NetScaler": [redirect("/logon/LogonPoint/index.html")],
    "Ivanti Connect Secure": [redirect("/dana-na/auth/url_default/welcome.cgi")],
    "Palo Alto GlobalProtect": [redirect("/global-protect/login.esp")],
    "Cisco ASA or AnyConnect": [redirect("/+CSCOE+/logon.html")],
    "SonicWall": [header("SonicWALL")],
    "F5 BIG-IP": [redirect("/my.policy")],
    "Sophos Firewall": [redirect("/userportal/webpages/myaccount/login.jsp")],
    "WatchGuard Firebox": [title("Fireware XTM User Authentication")],
    "Check Point gateway": [redirect("/sslvpn/Login/Login")],
    "Zyxel firewall": [title("USG FLEX 200")],
    "MikroTik RouterOS": [title("RouterOS router configuration page")],
    "Microsoft Exchange or Outlook on the web": [redirect("/owa/auth/logon.aspx?url=x")],
    "VMware ESXi": [title('" + ID_EESX_Welcome + "')],
    "VMware vCenter": [title('" + ID_VC_Welcome + "')],
}


def test_every_device_has_a_case():
    assert set(STRONG) == {d.name for d in DEVICES}


@pytest.mark.parametrize("name", sorted(STRONG))
def test_one_product_specific_sign_is_enough(name):
    result = scan(port(443, "https", scripts=STRONG[name]))
    assert names(result) == [name]
    found = edge_findings(edge_devices(result), NO_KEV)
    assert (found[0].title, found[0].status) == ("Edge device identified", Status.INFO)
    assert found[0].observed.startswith(f"203.0.113.10:443: {name}: ")
    assert "https://" in found[0].remediation


@pytest.mark.parametrize(
    "scripts",
    [
        [title("Fortinet, Citrix and Cisco support | Example IT")],
        [title("How to patch your SonicWall firewall")],
        [title("Sophos partner of the year")],
        [title("Outlook for 2027: our forecast")],
        [title("VPN")],
        [title("Login")],
        [title("FortiGate")],  # one weak sign on its own
        [header("NetScaler")],
        [redirect("/ui/")],
        [title("Did not follow redirect to https://my-owa.example.com/")],
        [cert(subject="commonName=owa.example.com")],
    ],
)
def test_a_vendor_s_name_or_one_weak_sign_is_not_a_device(scripts):
    assert names(scan(port(443, "https", scripts=scripts))) == []


def test_two_weak_signs_together_name_the_device():
    result = scan(port(443, "https", scripts=[title("FortiGate"), header("xxxxxxxx-xxxxx")]))
    assert names(result) == ["Fortinet FortiGate"]
    # One sign seen twice is still one sign.
    twice = scan(
        port(443, "https", scripts=[title("FortiGate")]),
        port(8443, "https", scripts=[title("FortiGate")]),
    )
    assert names(twice) == []


def test_a_management_login_is_raised_and_a_vpn_portal_is_not():
    portal = scan(port(443, "https", scripts=STRONG["Palo Alto GlobalProtect"]))
    assert "EXPOSE" not in {f.prefix for f in edge_findings(edge_devices(portal))}
    admin = scan(port(443, "https", scripts=STRONG["VMware ESXi"]))
    (raised,) = [f for f in edge_findings(edge_devices(admin)) if f.prefix == "EXPOSE"]
    assert raised.title == "Management interface exposed to the internet"
    assert raised.status is Status.MEDIUM and raised.hosts == ["203.0.113.10:443"]


KEV = parse_kev(
    {
        "catalogVersion": "2026.12.22",
        "vulnerabilities": [
            {
                "cveID": cve,
                "vendorProject": vendor,
                "product": product,
                "dateAdded": added,
                "knownRansomwareCampaignUse": "Unknown",
            }
            for cve, vendor, product, added in [
                ("CVE-2024-21762", "Fortinet", "FortiOS", "2024-02-09"),
                ("CVE-2024-55591", "Fortinet", "FortiOS and FortiProxy", "2025-01-14"),
                ("CVE-2023-48788", "Fortinet", "FortiClient EMS", "2024-03-25"),
                ("CVE-2024-3400", "Palo Alto Networks", "PAN-OS", "2024-04-12"),
            ]
        ],
    }
)


def test_known_exploited_cves_are_counted_and_the_device_is_not_called_vulnerable():
    fortigate = next(d for d in DEVICES if d.name == "Fortinet FortiGate")
    assert [e.cve_id for e in known_exploited(fortigate, KEV)] == [
        "CVE-2024-55591",
        "CVE-2024-21762",
    ]
    result = scan(port(443, "https", scripts=STRONG["Fortinet FortiGate"]))
    (found,) = kev_findings(edge_devices(result), KEV)
    assert found.status is Status.MANUAL_CHECK and found.manual_steps and found.reproduce
    # What matched is in it, because "Edge device identified" is left out.
    assert found.observed.startswith(
        '203.0.113.10:443: Fortinet FortiGate: redirect "/remote/login"; version not known; '
    )
    assert "2 known exploited CVEs in CISA KEV, newest CVE-2024-55591" in found.observed
    assert "does not say the device is affected" in found.why_it_matters
    assert found.remediation.endswith("https://fortiguard.fortinet.com/psirt")


def test_a_feed_that_did_not_load_is_said_and_not_counted_as_zero():
    result = scan(port(443, "https", scripts=STRONG["Fortinet FortiGate"]))
    (found,) = kev_findings(edge_devices(result), None)
    assert "CISA KEV not checked" in found.observed and "0 known" not in found.observed


# Exposure


@pytest.mark.parametrize(
    ("item", "wanted", "level"),
    [
        (port(1883, "mqtt"), "Message queue or cluster service", Status.MEDIUM),
        (port(5672, "amqp", "RabbitMQ"), "Message queue or cluster service", Status.MEDIUM),
        (port(2181, "zookeeper"), "Message queue or cluster service", Status.MEDIUM),
        (port(9092, "unknown"), "Message queue or cluster service", Status.MEDIUM),
        (port(8009, "ajp13", "Apache Jserv"), "Java RMI or AJP service", Status.MEDIUM),
        (port(1099, "java-rmi", "Java RMI"), "Java RMI or AJP service", Status.MEDIUM),
        (port(3260, "iscsi"), "iSCSI storage", Status.HIGH),
        (port(9100, "jetdirect"), "Printer service", Status.LOW),
        (port(631, "ipp", "CUPS"), "Printer service", Status.LOW),
        (port(11211, "memcache", protocol="udp"), "Database service", Status.MEDIUM),
        (port(6443, "unknown"), "Container or orchestration API", None),
    ],
)
def test_the_wider_exposure_rules(item, wanted, level):
    found = exposure_for(item)
    assert found.title == f"{wanted} exposed to the internet"
    assert level is None or found.level is level


def test_a_name_looked_up_from_the_port_number_does_not_hide_the_exposure():
    """Kafka does not answer nmap's probes, so nmap calls 9092 XmlIpcRegSvc."""
    kafka = port(9092, "XmlIpcRegSvc")
    kafka.service.method = "table"
    assert exposure_for(kafka).title.startswith("Message queue")
    web = port(9100, "http", "Prometheus node exporter")
    web.service.method = "probed"
    assert exposure_for(web) is None


def test_one_port_exposed_over_tcp_and_udp_is_listed_for_both():
    both = scan(port(11211, "memcache"), port(11211, "memcache", protocol="udp"))
    hosts = [h for f in exposure_findings(both) for h in f.hosts]
    assert hosts == ["203.0.113.10:11211", "203.0.113.10:11211/udp"]


# Certificate names


def test_certificate_names_outside_the_scope():
    item = cert(
        "commonName=www.example.com",
        names="DNS:www.example.com, DNS:vpn.example.com, DNS:*.example.com, DNS:printer.local",
    )
    result = scan(port(443, "https", scripts=[item]), user_names=["www.example.com"])
    (found,) = certificate_name_findings(result)
    assert found.status is Status.OBSERVATION
    assert found.observed == "203.0.113.10:443: vpn.example.com"
    assert "not scanned" in found.why_it_matters and "approval" in found.why_it_matters


def test_certificate_names_skip_a_cdn_and_names_that_are_not_hosts():
    item = cert("commonName=sni.example", names="DNS:other-customer.example")
    cdn = scan(port(443, "https", scripts=[item, header("cloudflare")]))
    assert certificate_name_findings(cdn) == []
    plain = cert("commonName=localhost", names="DNS:localhost, IP Address:10.0.0.1")
    assert certificate_name_findings(scan(port(443, "https", scripts=[plain]))) == []


# IPv6


def test_ipv6_address_is_an_observation():
    (found,) = ipv6_findings(
        {"www.example.com": ["2001:db8::1"]}, {"203.0.113.10": ["www.example.com"]}
    )
    assert (found.title, found.status) == ("IPv6 address not scanned", Status.OBSERVATION)
    assert "2001:db8::1" in found.observed and found.hosts == ["203.0.113.10"]


# Checks read from script output


def evaluate(check, result):
    host = result.live_hosts()[0]
    results = cb.ScriptResults()
    for item in host.ports:
        results.ports[item.key] = {s.script_id: s.output for s in item.scripts}
        results.ran |= {s.script_id for s in item.scripts}
    results.ran |= set(check.scripts)
    ports = check.ports(host)
    return check.evaluate(host, ports, results) if ports else []


def test_ntlm_names():
    ntlm = Script(
        script_id="http-ntlm-info",
        output="\n  Target_Name: CORP\n  NetBIOS_Domain_Name: CORP\n  NetBIOS_Computer_Name: MX1\n"
        "  DNS_Domain_Name: corp.example\n  DNS_Computer_Name: mx1.corp.example\n"
        "  Product_Version: 10.0.17763",
    )
    (found,) = evaluate(NtlmInfo(), scan(port(443, "https", scripts=[ntlm])))
    assert found.status is Status.INFO and "HTTP: " in found.observed
    assert "DNS_Computer_Name=mx1.corp.example" in found.observed


def test_java_debug_rmi_and_ajp():
    jdwp = Script(script_id="jdwp-info", output="\n  Available threads\n  Java version: 1.8.0")
    (found,) = evaluate(JavaDebugPort(), scan(port(8000, "jdwp", scripts=[jdwp])))
    assert (found.title, found.status) == ("Java debug port reachable", Status.CRITICAL)
    rmi = Script(
        script_id="rmi-dumpregistry",
        output="\n  jmxrmi\n    javax.management.remote.rmi.RMIServerImpl_Stub\n    @10.0.0.9:3412",
    )
    (found,) = evaluate(JavaRemoting(), scan(port(1099, "java-rmi", scripts=[rmi])))
    assert found.status is Status.MEDIUM and "lists jmxrmi" in found.observed
    ajp = Script(script_id="ajp-methods", output="\n  Supported methods: GET HEAD POST OPTIONS")
    (found,) = evaluate(JavaRemoting(), scan(port(8009, "ajp13", scripts=[ajp])))
    assert found.title == "Java RMI or AJP exposed" and "GET HEAD POST" in found.observed


def test_dns_recursion_is_medium_only_when_the_server_answered():
    on = Script(script_id="dns-recursion", output="Recursion appears to be enabled")
    (found,) = evaluate(DnsRecursion(), scan(port(53, "domain", protocol="udp", scripts=[on])))
    assert (found.title, found.status) == ("Open DNS recursion", Status.MEDIUM)
    (found,) = evaluate(DnsRecursion(), scan(port(53, "domain", protocol="udp")))
    assert found.status is Status.OK


def test_a_zone_transfer_is_offered_once_per_server():
    both = scan(port(53, "domain"), port(53, "domain", protocol="udp"))
    (tcp,) = evaluate(ZoneTransferTcp(), both)
    assert tcp.reproduce == ["dig axfr @203.0.113.10 <domain>"]
    assert evaluate(ZoneTransferUdp(), both) == []
    (udp,) = evaluate(ZoneTransferUdp(), scan(port(53, "domain", protocol="udp")))
    assert udp.status is Status.MANUAL_CHECK


def test_ike_is_identified_and_aggressive_mode_is_a_command():
    ike = Script(
        script_id="ike-version",
        output="\n  vendor_id: Fortinet FortiGate v5\n  attributes: \n    Dead Peer Detection v1.0",
    )
    result = scan(port(500, "isakmp", protocol="udp", scripts=[ike]))
    vpn, aggressive = evaluate(IkeVpn(), result)
    assert vpn.status is Status.INFO and "Fortinet FortiGate v5" in vpn.observed
    assert aggressive.status is Status.MANUAL_CHECK
    assert aggressive.reproduce == ["sudo ike-scan -M -A --id=vpn 203.0.113.10"]
    assert names(result) == ["Fortinet FortiGate"]


# Kubernetes


class Answers:
    is_root = True

    def __init__(self, status, body):
        self.answer = cb.HttpResult(status, body)
        self.urls = []

    async def http_get(self, check, target, url):
        self.urls.append(url)
        return self.answer


REFUSED = b'{"kind":"Status","apiVersion":"v1","status":"Failure","code":403}'


@pytest.mark.parametrize(
    ("check", "number", "status", "body", "wanted"),
    [
        (KubernetesApiAnonymous, 6443, 200, b'{"major":"1","gitVersion":"v1.31.2"}', Status.LOW),
        (KubernetesApiAnonymous, 6443, 401, b"", Status.OK),
        (KubernetesApiAnonymous, 6443, 403, REFUSED, Status.OK),
        (KubernetesApiAnonymous, 6443, 200, b"<html>hello</html>", Status.NOT_ASSESSED),
        (KubeletAnonymous, 10250, 401, b"Unauthorized", Status.OK),
        (KubeletAnonymous, 10250, 404, b"404 page not found", Status.MANUAL_CHECK),
        (EtcdAnonymous, 2379, 200, b'{"etcdserver":"3.5.16"}', Status.HIGH),
        (EtcdAnonymous, 2379, 200, b"[]", Status.NOT_ASSESSED),
    ],
)
def test_anonymous_access_is_one_get_of_version(check, number, status, body, wanted):
    host = scan(port(number, "unknown")).live_hosts()[0]
    ctx = Answers(status, body)
    (found,) = asyncio.run(check().run(ctx, host, check().ports(host)))
    assert found.status is wanted
    assert ctx.urls == [f"https://203.0.113.10:{number}/version"]


def test_external_findings_carry_the_device_findings():
    result = scan(port(443, "https", scripts=STRONG["VMware vCenter"]))
    found = {f.title for f in external_findings(result, KEV)}
    assert {"Edge device identified", "Management interface exposed to the internet"} <= found
