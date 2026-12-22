"""An Ubuntu 16.04 lab scanned with nmap 7.94SVN: Samba 4.3.11, Apache httpd 2.4.18 with a
self-signed 1024-bit SHA-1 certificate, Postfix and Dovecot with STARTTLS, Memcached and ntpd.

Every file is nmap's own XML. Nothing in it was written by hand."""

import asyncio

from conftest import NMAP_FIXTURES
from portgoblin.analysis.software import identify
from portgoblin.checks import base as cb
from portgoblin.checks.collected import BasicAuthOverHttp
from portgoblin.checks.databases import MemcachedTcp, MemcachedUdp
from portgoblin.checks.mail import (
    ImapPlainLogin,
    Pop3PlainLogin,
    SmtpOpenRelay,
    SmtpPlainLogin,
    SmtpUserLookups,
)
from portgoblin.checks.network import NtpInfo
from portgoblin.checks.tls import TlsCheck
from portgoblin.core.config import Config
from portgoblin.core.followup import FollowUpContext, FollowUps
from portgoblin.core.models import Host, Port, ScanResult, Script, Service, Status
from portgoblin.core.nmap_parser import parse_file, parse_many

CHECKS = NMAP_FIXTURES.parent / "checks"
LAB = "127.0.0.21"


def service_scan():
    return parse_file(NMAP_FIXTURES / "ubuntu1604_tcp.xml").hosts[LAB]


def checked(*names):
    """The service scan with the follow-up scans' script output, as a run ends up with."""
    files = [NMAP_FIXTURES / "ubuntu1604_tcp.xml", NMAP_FIXTURES / "ubuntu1604_udp.xml"]
    return parse_many([*files, *(CHECKS / n for n in names)]).hosts[LAB]


def run(check, host):
    ports = check.ports(host)
    results = cb.ScriptResults()
    for port in host.ports:
        results.ports[port.key] = {s.script_id: s.output for s in port.scripts}
    results.ran = {s.script_id for p in host.ports for s in p.scripts}
    return check.evaluate(host, ports, results) if ports else []


def problems(findings, port):
    return {
        (f.title, f.status)
        for f in findings
        if f.hosts == [f"{LAB}:{port}"] and f.status is not Status.OK
    }


# Certificates


def test_certificate_reused_from_the_service_scan_is_read_from_the_xml():
    """The text of this ssl-cert has only the subject and dates: 0.1.3 reported nothing."""
    host = service_scan()
    script = host.port("tcp", 443).script("ssl-cert")
    assert "Issuer" not in script.output and "Public Key bits" not in script.output
    assert script.fields["Public Key bits"] == "1024"
    assert script.fields["Signature Algorithm"] == "sha1WithRSAEncryption"
    assert script.fields["Issuer"] == script.fields["Subject"]
    found = run(TlsCheck(), checked("ubuntu1604_tls.xml"))
    assert ("Self-signed TLS certificate", Status.LOW) in problems(found, 443)
    weak = next(f for f in found if f.title == "Weak TLS certificate key or signature")
    assert "RSA 1024-bit key" in weak.observed and "sha1WithRSAEncryption" in weak.observed


def cert_host(output, fields=None):
    cert = Script(script_id="ssl-cert", output=output, fields=fields or {})
    ciphers = Script(script_id="ssl-enum-ciphers", output="\n  TLSv1.3: \n    ciphers: \n")
    port = Port(
        protocol="tcp",
        portid=443,
        state="open",
        service=Service(name="https", tunnel="ssl"),
        scripts=[cert, ciphers],
    )
    return Host(address=LAB, status="up", status_reason="syn-ack", ports=[port])


SHORT = (
    "Subject: commonName=www.example.com\n"
    "Not valid before: 2026-11-01T00:00:00\nNot valid after:  2099-01-01T00:00:00"
)


def test_an_unread_issuer_key_or_signature_is_not_assessed():
    """An older file whose XML has no certificate details must not pass silently."""
    found = run(TlsCheck(), cert_host(SHORT))
    missing = [f for f in found if f.status is Status.NOT_ASSESSED]
    assert any("issuer" in f.observed and "key" in f.observed for f in missing)


def test_a_valid_certificate_raises_nothing():
    fields = {
        "Subject": "commonName=www.example.com",
        "Issuer": "commonName=R11/organizationName=Let's Encrypt/countryName=US",
        "Public Key type": "rsa",
        "Public Key bits": "2048",
        "Signature Algorithm": "sha256WithRSAEncryption",
        "Not valid before": "2026-11-01T00:00:00",
        "Not valid after": "2099-01-01T00:00:00",
    }
    found = run(TlsCheck(), cert_host(SHORT, fields))
    assert not [f for f in found if "certificate" in f.title.lower() and f.status is not Status.OK]
    assert not [f for f in found if f.status is Status.NOT_ASSESSED]


def test_a_certificate_nmap_could_not_read_is_not_assessed():
    """ssl-enum-ciphers answered and ssl-cert did not, as on Dovecot's STARTTLS ports."""
    found = run(TlsCheck(), checked("ubuntu1604_tls.xml"))
    for port in (110, 143):
        texts = [f.observed for f in found if f.hosts == [f"{LAB}:{port}"]]
        assert any("could not read the certificate" in t for t in texts if t)


# STARTTLS and mail


def test_tls_is_checked_on_mail_ports_that_offer_starttls():
    host = checked("ubuntu1604_tls.xml")
    assert {p.portid for p in TlsCheck().ports(host)} >= {25, 110, 143, 443}
    found = run(TlsCheck(), host)
    assert ("Weak TLS cipher suites offered", Status.MEDIUM) in problems(found, 110)
    assert ("Self-signed TLS certificate", Status.LOW) in problems(found, 25)


def test_tls_on_port_25_is_low_at_most_and_says_why():
    found = [f for f in run(TlsCheck(), checked("ubuntu1604_tls.xml")) if f.hosts == [f"{LAB}:25"]]
    levels = {f.status for f in found}
    assert levels <= {Status.LOW, Status.INFO, Status.OK} and Status.LOW in levels
    weak = next(f for f in found if f.title == "Weak TLS cipher suites offered")
    assert "plain text" in weak.why_it_matters


def test_a_mail_port_without_starttls_is_not_tls_checked():
    smtp = Script(script_id="smtp-commands", output="mx.example, PIPELINING, SIZE 100, HELP")
    port = Port(
        protocol="tcp",
        portid=25,
        state="open",
        service=Service(name="smtp"),
        scripts=[smtp],
        default_scripts=True,
    )
    host = Host(address=LAB, status="up", status_reason="syn-ack", ports=[port])
    assert TlsCheck().ports(host) == []


def test_logins_offered_before_starttls():
    host = service_scan()
    for check, port, words in (
        (SmtpPlainLogin(), 25, "AUTH PLAIN, AUTH LOGIN"),
        (ImapPlainLogin(), 143, "AUTH=PLAIN, AUTH=LOGIN"),
        (Pop3PlainLogin(), 110, "USER, SASL PLAIN, SASL LOGIN"),
    ):
        (found,) = run(check, host)
        assert found.title == "Mail login allowed without encryption"
        assert found.status is Status.MEDIUM and found.hosts == [f"{LAB}:{port}"]
        assert words in found.observed


def mail_host(name, port, script, output):
    item = Port(
        protocol="tcp",
        portid=port,
        state="open",
        service=Service(name=name),
        scripts=[Script(script_id=script, output=output)],
    )
    return Host(address=LAB, status="up", status_reason="syn-ack", ports=[item])


def test_no_plain_login_when_the_server_holds_it_back():
    cases = [
        (SmtpPlainLogin(), "smtp", 25, "smtp-commands", "mx, STARTTLS, 8BITMIME, AUTH CRAM-MD5"),
        (ImapPlainLogin(), "imap", 143, "imap-capabilities", "STARTTLS LOGINDISABLED IMAP4rev1"),
        (Pop3PlainLogin(), "pop3", 110, "pop3-capabilities", "STLS TOP SASL UIDL"),
    ]
    for check, name, port, script, output in cases:
        (found,) = run(check, mail_host(name, port, script, output))
        assert found.status is Status.OK, name


def test_vrfy_is_reported_and_an_open_relay_is_never_tested():
    host = service_scan()
    (vrfy,) = run(SmtpUserLookups(), host)
    assert vrfy.status is Status.INFO and vrfy.observed == f"{LAB}:25: VRFY"
    assert SmtpOpenRelay.scripts == ()
    (relay,) = run(SmtpOpenRelay(), host)
    assert relay.status is Status.MANUAL_CHECK
    assert relay.reproduce == [f"nmap -Pn -sV --script smtp-open-relay -p 25 {LAB}"]


# Versions


def test_samba_version_is_joined_to_its_cpe():
    """nmap gives version "4.3.11-Ubuntu" and the CPE cpe:/a:samba:samba with no version."""
    port = service_scan().port("tcp", 445)
    assert port.service.version == "4.3.11-Ubuntu"
    assert "cpe:/a:samba:samba" in port.service.cpes
    assert identify(port).cpes[0].startswith("cpe:2.3:a:samba:samba:4.3.11:")


def test_apache_is_read_from_a_product_in_name_version_form():
    port = service_scan().port("tcp", 443)
    assert port.service.product == "Apache/2.4.18 (Ubuntu)" and not port.service.cpes
    software = identify(port)
    assert software.version == "2.4.18"
    assert software.cpes[0].startswith("cpe:2.3:a:apache:http_server:2.4.18:")


def test_a_version_range_is_never_a_version():
    port = service_scan().port("tcp", 139)
    assert port.service.version == "3.X - 4.X"
    assert identify(port).cpes == []
    slapd = Service(name="ldap", product="OpenLDAP", version="2.2.X - 2.3.X")
    slapd.cpes = ["cpe:/a:openldap:openldap:2.2", "cpe:/a:openldap:openldap"]
    assert identify(Port(protocol="tcp", portid=389, state="open", service=slapd)).cpes == []


def test_only_known_products_are_read_from_name_version_text():
    made_up = Service(name="http", product="AcmeThing/9.9.1 (Ubuntu)")
    assert identify(Port(protocol="tcp", portid=80, state="open", service=made_up)).cpes == []


# Collected results


def test_basic_authentication_over_http_only():
    (found,) = run(BasicAuthOverHttp(), service_scan())  # 443 asks for it too, over TLS
    assert found.status is Status.HIGH and found.hosts == [f"{LAB}:80"]


def test_memcached_over_tcp_and_udp():
    host = checked("ubuntu1604_memcached.xml", "ubuntu1604_udp.xml")
    (tcp,) = run(MemcachedTcp(), host)
    (udp,) = run(MemcachedUdp(), host)
    assert (tcp.title, tcp.status) == ("Unauthenticated Memcached", Status.HIGH)
    assert (udp.title, udp.status) == ("Unauthenticated Memcached", Status.HIGH)
    assert udp.hosts == [f"{LAB}:11211/udp"]
    assert "amplify" in udp.why_it_matters and "amplify" not in tcp.why_it_matters


def test_ntp_details_and_monlist_as_a_command_only():
    info, monlist = run(NtpInfo(), checked("ubuntu1604_udp.xml"))
    assert info.status is Status.INFO and "4.2.8p4" in info.observed
    assert monlist.status is Status.MANUAL_CHECK and "ntp-monlist" in monlist.reproduce[0]
    assert "ntp-monlist" not in Config().nse.allowlist


def test_default_script_output_is_not_asked_for_again(tmp_path):
    """The mail checks read what the service scan's default scripts already found."""

    class NoRunner:
        async def run(self, cmd, on_line=None):
            raise AssertionError(f"nothing should be sent: {cmd}")

    host = service_scan()
    host.ports = [p for p in host.ports if p.portid in (25, 110, 143)]
    followups = FollowUps(
        Config(),
        NoRunner(),
        tmp_path,
        {n: {"default", "safe"} for n in ("smtp-commands", "imap-capabilities")}
        | {"pop3-capabilities": {"default", "safe"}},
        FollowUpContext(Config(), True, which=lambda name: None),
        checks=[SmtpPlainLogin(), ImapPlainLogin(), Pop3PlainLogin(), BasicAuthOverHttp()],
    )
    found = asyncio.run(followups.run(ScanResult(hosts={LAB: host})))
    assert len(found) == 3
    assert f"MAIL {LAB}:25" in followups.checked and f"WEB {LAB}:25" in followups.checked
