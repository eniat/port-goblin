"""External tests: services that should not face the internet (EXPOSE) and addresses that may
belong to a CDN, WAF or hosting provider rather than the client (SCOPE).

Both read the scan results only. Nothing here sends traffic.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from portgoblin.analysis.edge import edge_devices, edge_findings
from portgoblin.checks.base import finding, hp
from portgoblin.checks.tls import cert_fields
from portgoblin.core.models import Finding, Host, Port, ScanResult, Status, worst
from portgoblin.intelligence.kev import KevCatalogue


@dataclass(frozen=True)
class Exposure:
    title: str
    level: Status
    names: frozenset[str]
    products: tuple[str, ...]
    ports: frozenset[tuple[str, int]]
    why: str
    fix: str


MAX_CERT_NAMES = 30
FIREWALL_FIX = (
    "Remove the service from the internet: allow only known source addresses at the firewall, "
    "or put it behind a VPN."
)

REMOTE_ADMIN = "Remote administration service exposed to the internet"
JAVA_REMOTING = "Java RMI or AJP service exposed to the internet"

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
                ("udp", 11211),
                ("tcp", 27017),
            }
        ),
        "Databases reachable from the internet are open to password guessing and to any "
        "unauthenticated access or vulnerability in the server, and hold the data an attacker "
        "is after.",
        FIREWALL_FIX,
    ),
    Exposure(
        REMOTE_ADMIN,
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
        "Message queue or cluster service exposed to the internet",
        Status.MEDIUM,
        frozenset({"mqtt", "secure-mqtt", "amqp", "amqps", "zookeeper", "kafka", "epmd"}),
        ("rabbitmq", "zookeeper", "kafka", "mosquitto", "activemq"),
        frozenset({("tcp", 1883), ("tcp", 8883), ("tcp", 5671), ("tcp", 5672), ("tcp", 2181)})
        | frozenset({("tcp", 9092), ("tcp", 4369)}),
        "MQTT, RabbitMQ, ZooKeeper and Kafka carry messages and settings between servers. Many "
        "are set up with no login or a default one, and anyone who gets in can read and change "
        "what the servers behind them act on.",
        FIREWALL_FIX,
    ),
    Exposure(
        JAVA_REMOTING,
        Status.MEDIUM,
        frozenset({"java-rmi", "rmiregistry", "ajp13", "ajp12"}),
        ("java rmi", "apache jserv"),
        frozenset({("tcp", 1099), ("tcp", 1098), ("tcp", 8009)}),
        "RMI and AJP are meant for other servers, not for clients. RMI is open to "
        "deserialisation and JMX attacks, and AJP to file reads on unpatched Tomcat (Ghostcat, "
        "CVE-2020-1938).",
        FIREWALL_FIX,
    ),
    Exposure(
        "iSCSI storage exposed to the internet",
        Status.HIGH,
        frozenset({"iscsi", "iscsi-target"}),
        (),
        frozenset({("tcp", 3260)}),
        "iSCSI gives access to whole disks. Without CHAP anyone who can reach it can mount them, "
        "and with it the traffic is still not encrypted.",
        FIREWALL_FIX,
    ),
    Exposure(
        "Printer service exposed to the internet",
        Status.LOW,
        frozenset({"jetdirect", "hp-pjl", "printer", "ipp"}),
        ("cups",),
        frozenset({("tcp", 9100), ("tcp", 515), ("tcp", 631), ("udp", 631)}),
        "Anyone can print to the device, and printers often give away documents, address books "
        "and stored credentials.",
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
    # method "table": nmap only looked the port number up and did not recognise the service.
    guessed = name in GENERIC_NAMES or bool(service and service.method == "table")
    if guessed and not product:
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
            # Named as every UDP check names it, or the same TCP port would hide it.
            target = hp(host, port) + ("/udp" if port.protocol == "udp" else "")
            out.append(
                finding(
                    "EXPOSE",
                    "external-exposure",
                    exposure.title,
                    exposure.level,
                    [target],
                    exposure.why,
                    observed=f"{target}: {port.protocol.upper()} {port.portid} open, " f"{label}",
                    fix=exposure.fix,
                    reproduce=[_repro(host, port)],
                )
            )
    return out


# Check findings that say no more than that the service is there, which EXPOSE says too:
# title -> (check, protocol, EXPOSE title). Findings that prove something else, such as a
# database without a login, keep their EXPOSE finding: closing the port is a second fix.
SAME_AS_EXPOSED = {
    "Telnet exposed": ("telnet", "tcp", REMOTE_ADMIN),
    "rlogin, rsh or rexec exposed": ("r-services", "tcp", REMOTE_ADMIN),
    "IPMI exposed": ("ipmi", "udp", REMOTE_ADMIN),
    "Java RMI or AJP exposed": ("java-remoting", "tcp", JAVA_REMOTING),
}
REACHABLE = "The port is reachable from the internet, so anyone can try it."


def join_exposures(findings: list[Finding]) -> list[Finding]:
    """External mode: one finding for a port that both a check and EXPOSE only call exposed.

    The check's finding is kept, at the higher level and with the firewall fix. EXPOSE still
    lists every port the check did not raise."""
    levels = {exposure.title: exposure.level for exposure in EXPOSURES}
    raised: set[tuple[str, str]] = set()  # (EXPOSE title, target as EXPOSE names it)
    out: list[Finding] = []
    for item in findings:
        same = SAME_AS_EXPOSED.get(item.title)
        if same:
            _check, protocol, title = same
            udp = "/udp" if protocol == "udp" else ""
            raised |= {(title, host.removesuffix("/udp") + udp) for host in item.hosts}
            item = item.model_copy(
                update={
                    "status": worst([item.status, levels[title]]),
                    "why_it_matters": f"{item.why_it_matters}\n{REACHABLE}",
                    "remediation": "\n".join(f for f in (item.remediation, FIREWALL_FIX) if f),
                }
            )
        out.append(item)
    return [f for f in out if f.prefix != "EXPOSE" or (f.title, f.hosts[0]) not in raised]


@dataclass(frozen=True)
class Provider:
    name: str
    ptr: tuple[str, ...]  # reverse DNS suffixes
    banner: tuple[str, ...]  # words in service products or HTTP Server headers
    cdn: bool = True  # serves sites for others from its own addresses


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
    Provider("WP Engine", ("wpengine.com",), ("wp engine",), cdn=False),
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
        cdn=False,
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


def is_cdn(host: Host) -> bool:
    """Whether the address looks like a CDN's, as opposed to a hosting provider's."""
    evidence = provider_evidence(host)
    return bool(evidence and evidence[0].cdn)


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


HOSTNAME = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")
SAN_NAME = re.compile(r"DNS:([^,\s]+)")
LOCAL_SUFFIXES = (".local", ".localdomain", ".lan", ".internal", ".invalid", ".localhost")


def certificate_names(port: Port) -> list[str]:
    """The hostnames in a port's certificate: subject alternative names and common name."""
    script = port.script("ssl-cert")
    if not script:
        return []
    fields = cert_fields(script)
    names = SAN_NAME.findall(fields.get("Subject Alternative Name", "") or script.output)
    common = re.search(r"commonName=([^/]+)", fields.get("Subject", ""))
    names += [common.group(1)] if common else []
    cleaned = dict.fromkeys(name.strip().lower().rstrip(".") for name in names)
    return [n for n in cleaned if HOSTNAME.match(n) and not n.endswith(LOCAL_SUFFIXES)]


def _in_scope(name: str, scope: set[str]) -> bool:
    if name in scope:
        return True
    # A wildcard only repeats a scope name it covers: *.example.com and www.example.com.
    return name.startswith("*.") and any(s.partition(".")[2] == name[2:] for s in scope)


def certificate_name_findings(result: ScanResult) -> list[Finding]:
    """Hostnames in certificates that are not in the scope. Nothing is looked up or scanned."""
    hosts = result.live_hosts()
    scope = {name.lower().rstrip(".") for host in hosts for name in host.user_hostnames}
    out: list[Finding] = []
    for host in hosts:
        if is_cdn(host):
            continue  # a CDN's certificate lists its other customers
        for port in sorted(host.ports, key=lambda p: p.portid):
            if port.state != "open" or port.protocol != "tcp":
                continue
            names = [n for n in certificate_names(port) if not _in_scope(n, scope)]
            if not names:
                continue
            shown = ", ".join(names[:MAX_CERT_NAMES])
            if len(names) > MAX_CERT_NAMES:
                shown += f" (+{len(names) - MAX_CERT_NAMES} more)"
            target = hp(host, port)
            out.append(
                finding(
                    "SCOPE",
                    "certificate-names",
                    "Certificate names not in the scope",
                    Status.OBSERVATION,
                    [target],
                    "The certificate names hosts that are not in the scope. They were not "
                    "scanned, and need the client's approval before they are.",
                    observed=f"{target}: {shown}",
                    reproduce=[f"nmap -Pn -sV --script ssl-cert -p {port.portid} {host.address}"],
                    manual=["Ask the client whether these names should be added to the scope."],
                )
            )
    return out


def external_findings(result: ScanResult, kev: KevCatalogue | None = None) -> list[Finding]:
    return (
        exposure_findings(result)
        + provider_findings(result)
        + certificate_name_findings(result)
        + edge_findings(edge_devices(result), kev)
    )


def ipv6_findings(ipv6: dict[str, list[str]], hostnames: dict[str, list[str]]) -> list[Finding]:
    """Scope hostnames that also have an IPv6 address: PortGoblin scans IPv4 only."""
    out = []
    for address, names in hostnames.items():
        for name in names:
            if name not in ipv6:
                continue
            out.append(
                finding(
                    "SCOPE",
                    "ipv6",
                    "IPv6 address not scanned",
                    Status.OBSERVATION,
                    [address],
                    "The hostname also has an IPv6 address, which PortGoblin does not scan. "
                    "Firewall rules are often written for IPv4 only, so ports closed here can "
                    "be open there.",
                    observed=f"{address}: {name} is also {', '.join(ipv6[name])}",
                    manual=[
                        "If IPv6 is in scope, scan it from a machine with IPv6: "
                        f"sudo nmap -6 -Pn -sS -sV -p- {ipv6[name][0]}"
                    ],
                )
            )
    return out
