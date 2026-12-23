"""One scan with every kind of finding 0.1.5 joined, on two hosts. No traffic is sent.

It only uses what 0.1.4 has too: tests/fixtures/compare/0.1.4.json was written by running this
file with PortGoblin 0.1.4 (PYTHONPATH=<v0.1.4 checkout>:tests python tests/shared_lab.py FILE).
"""

import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

from portgoblin.analysis import external
from portgoblin.analysis.versions import VersionIntel
from portgoblin.checks import base, load_checks
from portgoblin.checks.smb import SmbNullGuest
from portgoblin.checks.tls import TlsCheck
from portgoblin.core.models import Host, Port, Report, ScanResult, Script, Service, VersionRow
from portgoblin.intelligence.kev import parse_kev
from portgoblin.output import export

A, B = "203.0.113.10", "203.0.113.11"
CHECKS = Path(__file__).parent / "fixtures" / "checks"

SSLV3 = """
  SSLv3:
    ciphers:
      TLS_RSA_WITH_RC4_128_SHA (rsa 2048) - C
    warnings:
      Broken cipher RC4 is deprecated by RFC 7465
      CBC-mode cipher in SSLv3 (CVE-2014-3566)
      Forward Secrecy not supported by any cipher
  least strength: C
"""
TLS10 = """
  TLSv1.0:
    ciphers:
      TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - D
      TLS_RSA_WITH_RC4_128_MD5 (rsa 2048) - D
    warnings:
      64-bit block cipher 3DES vulnerable to SWEET32 attack
      Ciphersuite uses MD5 for message integrity
  least strength: D
"""
NO_FS = """
  TLSv1.2:
    ciphers:
      TLS_RSA_WITH_AES_128_GCM_SHA256 (rsa 2048) - A
    warnings:
      Forward Secrecy not supported by any cipher
  least strength: A
"""
NTLM = "\n  Target_Name: ACME\n  DNS_Computer_Name: {}.acme.example\n  Product_Version: 10.0.17763"

KEV = parse_kev(
    {
        "catalogVersion": "2026.12.22",
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-55591",
                "vendorProject": "Fortinet",
                "product": "FortiOS",
                "dateAdded": "2025-01-14",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
)


def port(number, name, product=None, version=None, protocol="tcp", tunnel=None, **scripts):
    return Port(
        protocol=protocol,
        portid=number,
        state="open",
        service=Service(
            name=name, product=product, version=version, tunnel=tunnel, method="probed"
        ),
        scripts=[Script(script_id=k.replace("_", "-"), output=v) for k, v in scripts.items()],
        default_scripts=True,
    )


def algorithms(ciphers, kex=("curve25519-sha256",)):
    lines = [f"\n  kex_algorithms: ({len(kex)})", *(f"      {k}" for k in kex)]
    lines += [f"  encryption_algorithms: ({len(ciphers)})", *(f"      {c}" for c in ciphers)]
    return "\n".join(lines)


def certificate(bits, signature, subject="commonName=mail.acme.example", issuer="commonName=CA"):
    fields = {
        "Subject": subject,
        "Issuer": issuer,
        "Public Key type": "rsa",
        "Public Key bits": bits,
        "Signature Algorithm": signature,
        "Not valid after": "2030-01-01T00:00:00",
    }
    return "\n".join(f"{key}: {value}" for key, value in fields.items())


GOOD = certificate("2048", "sha256WithRSAEncryption")
RMI = "\n  jmxrmi\n    javax.management.remote.rmi.RMIServerImpl_Stub"
IPMI = "\n  Version:\n    IPMI-2.0"


def redirect(path):
    return f"Did not follow redirect to https://203.0.113.10{path}"


def hosts():
    a = [
        port(22, "ssh", ssh2_enum_algos=algorithms(["aes128-cbc"])),
        port(23, "telnet", "Linux telnetd"),
        port(80, "http", http_ntlm_info=NTLM.format("web01")),
        port(443, "https", tunnel="ssl", ssl_enum_ciphers=SSLV3, ssl_cert=GOOD),
        port(445, "microsoft-ds"),
        port(513, "login"),
        port(1099, "java-rmi", rmi_dumpregistry=RMI),
        port(2222, "ssh", ssh2_enum_algos=algorithms(["3des-cbc", "arcfour"])),
        port(2323, "telnet", "Linux telnetd"),
        port(3389, "ms-wbt-server", rdp_ntlm_info=NTLM.format("dc01")),
        port(4443, "https", http_title=redirect("/remote/login?lang=en")),
        port(4444, "https", http_title=redirect("/my.policy")),
        port(6379, "redis", "Redis key-value store", "7.0.15"),
        port(8009, "ajp13"),  # ajp-methods said nothing, so only EXPOSE lists it
        port(
            8443,
            "https",
            tunnel="ssl",
            ssl_enum_ciphers=TLS10,
            ssl_cert=certificate("1024", "sha256WithRSAEncryption"),
        ),
        port(
            9443,
            "https",
            tunnel="ssl",
            ssl_enum_ciphers=NO_FS,
            ssl_cert=certificate("2048", "sha1WithRSAEncryption"),
        ),
        port(623, "asf-rmcp", protocol="udp", ipmi_version=IPMI),
    ]
    b = [
        port(23, "telnet", "Linux telnetd"),
        port(80, "http", "nginx", "1.24.0"),
        port(443, "https", tunnel="ssl", ssl_enum_ciphers=TLS10, ssl_cert=GOOD),
        port(445, "microsoft-ds"),
        port(6379, "redis", "Redis key-value store", "7.0.15"),
    ]
    signing = Script(
        script_id="smb2-security-mode",
        output="\n  3:1:1:\n    Message signing enabled but not required",
    )
    return {
        address: Host(
            address=address,
            status="up",
            status_reason="syn-ack",
            ports=ports,
            scripts=[signing],
        )
        for address, ports in ((A, a), (B, b))
    }


class Tools:
    """netexec as the lab's Samba answered it. On B both sessions are accepted without shares."""

    is_root = True

    def tool(self, name):
        return "/usr/bin/netexec" if name == "netexec" else None

    def netexec_safe(self, path):
        return True

    def record(self, record):
        pass

    async def run_tool(self, check, target, cmd):
        null = cmd[cmd.index("-u") + 1] == "" and target.startswith(A)
        name = "smb_weak_nxc_null.txt" if null else "smb_weak_nxc_guest.txt"
        return base.ToolResult(0, (CHECKS / name).read_text(encoding="utf-8"), "")


def eol_row(target, service, eol, cpe, name, latest):
    return VersionRow(
        target=target,
        service=service,
        product=name,
        version=service.rsplit(" ", 1)[1],
        cpes=[cpe],
        eol=eol,
        eol_cpe=cpe,
        eol_software=name,
        eol_version=service.rsplit(" ", 1)[1],
        eol_latest=latest,
        unsupported=True,
        fixes={cpe: f"{name}: upgrade to {latest} or later: https://example.org/{name.lower()}"},
    )


def version_rows(addresses):
    redis = "Redis 7.0 ended 2024-07-29 (https://endoflife.date/redis)"
    nginx = "nginx 1.24 ended 2024-04-23 (https://endoflife.date/nginx)"
    rows = [
        eol_row(f"{a}:6379", "Redis 7.0.15", redis, "cpe:2.3:a:redis:redis:7.0.15", "Redis", "8.12")
        for a in (A, B)
    ]
    rows.append(
        eol_row(f"{B}:80", "nginx 1.24.0", nginx, "cpe:2.3:a:f5:nginx:1.24.0", "nginx", "1.31")
    )
    return [row for row in rows if row.target.split(":")[0] in addresses]


def check_findings(host, skip=()):
    results = base.ScriptResults(host={s.script_id: s.output for s in host.scripts})
    for item in host.ports:
        results.ports[item.key] = {s.script_id: s.output for s in item.scripts}
    found = []
    checked = set()
    for check in load_checks():
        ports = check.ports(host)
        if not ports or check.check_id in skip:
            continue
        if isinstance(check, TlsCheck):
            check = TlsCheck(now=datetime(2026, 12, 22, tzinfo=UTC))
        checked |= {f"{check.prefix} {p.label_on(host)}" for p in ports}
        if isinstance(check, SmbNullGuest):
            found += asyncio.run(check.run(Tools(), host, ports))
        elif hasattr(check, "evaluate"):
            found += check.evaluate(host, ports, results)
    return found, checked


def lab_report(addresses=(A, B), mode="external", skip=()):
    """The report a scan of these hosts gives. skip: check IDs that did not run."""
    scan = ScanResult(hosts={k: v for k, v in hosts().items() if k in addresses})
    findings, checked = [], set()
    for host in scan.hosts.values():
        found, ran = check_findings(host, skip)
        findings += found
        checked |= ran
    rows = version_rows(addresses)
    findings += VersionIntel(None)._findings(rows)
    if mode == "external":
        findings += external.external_findings(scan, KEV)
        if hasattr(external, "join_exposures"):  # not in 0.1.4
            findings = external.join_exposures(findings)
    return Report(
        source="scan",
        mode=mode,
        scan=scan,
        scope_ips=list(addresses),
        findings=findings,
        checks_run=True,
        checked=checked,
        intel_run=True,
        version_rows=rows,
    )


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(export.to_json(lab_report()), encoding="utf-8")
