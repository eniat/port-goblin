"""External tests: services that should not face the internet (EXPOSE) and addresses that may
belong to a CDN, WAF or hosting provider rather than the client (SCOPE).

Both read the scan results only. Nothing here sends traffic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from portgoblin.checks.base import finding, hp
from portgoblin.core.models import Finding, Host, Port, ScanResult, Status


@dataclass(frozen=True)
class Exposure:
    title: str
    level: Status
    names: frozenset[str]
    products: tuple[str, ...]
    ports: frozenset[tuple[str, int]]
    why: str
    fix: str


FIREWALL_FIX = (
    "Remove the service from the internet: allow only known source addresses at the firewall, "
    "or put it behind a VPN."
)

EXPOSURES = [
    Exposure(
        "File sharing or RPC service exposed to the internet",
        Status.HIGH,
        frozenset({"microsoft-ds", "netbios-ssn", "netbios-ns", "smb", "msrpc", "rpcbind", "nfs"}),
        (),
        frozenset({("tcp", 445), ("tcp", 139), ("udp", 137), ("tcp", 135), ("tcp", 111)})
        | frozenset({("udp", 111), ("tcp", 2049), ("udp", 2049)}),
        "SMB, NetBIOS, RPC and NFS are built for trusted networks. Exposed to the internet they "
        "invite password spraying, relay and exploitation of the next wormable bug.",
        FIREWALL_FIX,
    ),
    Exposure(
        "Database service exposed to the internet",
        Status.MEDIUM,
        frozenset(
            {
                "mysql",
                "ms-sql-s",
                "ms-sql-m",
                "postgresql",
                "oracle-tns",
                "oracle",
                "mongodb",
                "mongod",
                "redis",
                "cassandra",
                "couchdb",
                "memcache",
                "memcached",
                "elasticsearch",
                "db2",
                "influxdb",
            }
        ),
        ("elasticsearch", "mongodb", "redis", "mysql", "mariadb", "postgresql", "couchdb"),
        frozenset(
            {
                ("tcp", 1433),
                ("tcp", 1521),
                ("tcp", 3306),
                ("tcp", 5432),
                ("tcp", 5984),
                ("tcp", 6379),
                ("tcp", 9042),
                ("tcp", 9200),
                ("tcp", 9300),
                ("tcp", 11211),
                ("tcp", 27017),
            }
        ),
        "Databases reachable from the internet are open to password guessing and to any "
        "unauthenticated access or vulnerability in the server, and hold the data an attacker "
        "is after.",
        FIREWALL_FIX,
    ),
    Exposure(
        "Remote administration service exposed to the internet",
        Status.MEDIUM,
        frozenset(
            {
                "ms-wbt-server",
                "rdp",
                "vnc",
                "vnc-http",
                "telnet",
                "wsman",
                "wsmans",
                "winrm",
                "asf-rmcp",
                "ipmi",
                "login",
                "shell",
                "exec",
                "x11",
            }
        ),
        (),
        frozenset({("tcp", 3389), ("tcp", 23), ("tcp", 5985), ("tcp", 5986), ("udp", 623)})
        | frozenset({("tcp", 512), ("tcp", 513), ("tcp", 514)})
        | frozenset(("tcp", port) for port in range(5900, 5911)),
        "Remote desktop and remote shell services are a common way in: password spraying, "
        "credential stuffing and pre-authentication bugs (for example BlueKeep on RDP).",
        FIREWALL_FIX + " Require MFA for remote access.",
    ),
    Exposure(
        "Container or orchestration API exposed to the internet",
        Status.MEDIUM,
        frozenset({"docker", "kubernetes", "etcd-client", "etcd"}),
        ("docker", "kubernetes", "kubelet", "etcd"),
        frozenset({("tcp", 2375), ("tcp", 2376), ("tcp", 6443), ("tcp", 10250), ("tcp", 2379)}),
        "These APIs control the containers and often the host. Even with authentication on, "
        "they should only be reachable from management networks.",
        FIREWALL_FIX,
    ),
    Exposure(
        "SNMP exposed to the internet",
        Status.LOW,
        frozenset({"snmp"}),
        (),
        frozenset({("udp", 161)}),
        "SNMP gives device details and, with a guessed community string, often configuration. "
        "It is also used for reflection attacks.",
        FIREWALL_FIX,
    ),
    Exposure(
        "SSH exposed to the internet",
        Status.INFO,
        frozenset({"ssh"}),
        (),
        frozenset(),
        "SSH is often exposed on purpose. Listed so the client can confirm each one is meant to "
        "be reachable and uses keys rather than passwords.",
        "Confirm the exposure is intended. Allow only key authentication, or restrict source "
        "addresses.",
    ),
]

GENERIC_NAMES = {"", "unknown", "tcpwrapped", "http", "https", "http-proxy", "ssl"}


def exposure_for(port: Port) -> Exposure | None:
    """Which exposure a port is, by nmap's service name, then product, then port number
    (only when nmap could not name the service)."""
    service = port.service
    name = (service.name or "").lower() if service else ""
    product = (service.product or "").lower() if service else ""
    for exposure in EXPOSURES:
        if name in exposure.names:
            return exposure
    for exposure in EXPOSURES:
        if any(word in product for word in exposure.products):
            return exposure
    if name in GENERIC_NAMES and not product:
        for exposure in EXPOSURES:
            if port.key in exposure.ports:
                return exposure
    return None


def _repro(host: Host, port: Port) -> str:
    if port.protocol == "udp":
        return f"sudo nmap -Pn -sU -sV -p {port.portid} {host.address}"
    return f"nmap -Pn -sV -p {port.portid} {host.address}"


def exposure_findings(result: ScanResult) -> list[Finding]:
    """One finding per exposed host and port. UDP open|filtered is not confirmed, so it is
    left out."""
    out: list[Finding] = []
    for host in result.live_hosts():
        for port in sorted(host.ports, key=lambda p: (p.protocol, p.portid)):
            if port.state != "open":
                continue
            exposure = exposure_for(port)
            if exposure is None:
                continue
            label = port.service.label if port.service else "unknown"
            out.append(
                finding(
                    "EXPOSE",
                    "external-exposure",
                    exposure.title,
                    exposure.level,
                    [hp(host, port)],
                    exposure.why,
                    observed=f"{hp(host, port)}: {port.protocol.upper()} {port.portid} open, "
                    f"{label}",
                    fix=exposure.fix,
                    reproduce=[_repro(host, port)],
                )
            )
    return out


@dataclass(frozen=True)
class Provider:
    name: str
    ptr: tuple[str, ...]  # reverse DNS suffixes
    banner: tuple[str, ...]  # words in service products or HTTP Server headers


PROVIDERS = [
    Provider("Cloudflare", ("cloudflare.com", "cloudflare.net"), ("cloudflare",)),
    Provider(
        "Akamai",
        ("akamaitechnologies.com", "akamaiedge.net", "akamai.net", "akamaihd.net"),
        ("akamaighost", "akamai"),
    ),
    Provider("Amazon CloudFront", ("cloudfront.net",), ("cloudfront", "amazons3")),
    Provider("Fastly", ("fastly.net", "fastlylb.net"), ("fastly",)),
    Provider("Azure Front Door", ("azurefd.net", "azureedge.net", "msedge.net"), ("azurefd",)),
    Provider("Imperva", ("incapdns.net", "impervadns.net"), ("incapsula", "imperva")),
    Provider("Sucuri", ("sucuri.net",), ("sucuri", "cloudproxy")),
    Provider("Google front end", ("1e100.net",), ("google frontend", "gfe")),
    Provider("Netlify", ("netlify.com", "netlify.app"), ("netlify",)),
    Provider("WP Engine", ("wpengine.com",), ("wp engine",)),
    Provider(
        "Shared hosting",
        (
            "secureserver.net",
            "websitewelcome.com",
            "bluehost.com",
            "hostgator.com",
            "siteground.net",
            "dreamhost.com",
            "ovh.net",
            "hostinger.com",
        ),
        (),
    ),
]


def provider_from_name(name: str) -> Provider | None:
    name = name.lower().rstrip(".")
    for provider in PROVIDERS:
        if any(name == suffix or name.endswith("." + suffix) for suffix in provider.ptr):
            return provider
    return None


def _banner_words(host: Host) -> list[tuple[str, str]]:
    """(where, text) for every product and HTTP Server header nmap recorded."""
    found = []
    for port in host.ports:
        if port.state != "open":
            continue
        if port.service and port.service.product:
            found.append((f"port {port.portid} product", port.service.product))
        header = port.script("http-server-header")
        if header and header.output.strip():
            found.append((f"port {port.portid} Server header", header.output.strip()))
    return found


def provider_evidence(host: Host) -> tuple[Provider, str] | None:
    """The provider a host may belong to, and why PortGoblin thinks so."""
    for name in host.hostnames:
        if name in host.user_hostnames:
            continue  # the tester's own scope name says nothing about the owner
        provider = provider_from_name(name)
        if provider:
            return provider, f"reverse DNS {name}"
    for where, text in _banner_words(host):
        lowered = text.lower()
        for provider in PROVIDERS:
            if any(re.search(rf"\b{re.escape(word)}\b", lowered) for word in provider.banner):
                return provider, f"{where} {text}"
    return None


def provider_findings(result: ScanResult) -> list[Finding]:
    out = []
    for host in result.live_hosts():
        evidence = provider_evidence(host)
        if evidence is None:
            continue
        provider, why = evidence
        out.append(
            finding(
                "SCOPE",
                "provider-address",
                "Address may belong to a CDN or hosting provider",
                Status.OBSERVATION,
                [host.address],
                f"The address looks like {provider.name}'s, which serves many customers. The scan "
                "may have reached the provider rather than the client's own server, and findings "
                "on it may be the provider's to fix.",
                observed=f"{host.address}: {why} ({provider.name})",
                manual=[
                    "Confirm with the client that the address is theirs to authorise, or that "
                    "the provider's terms allow testing, before reporting findings on it."
                ],
            )
        )
    return out


def external_findings(result: ScanResult) -> list[Finding]:
    return exposure_findings(result) + provider_findings(result)
