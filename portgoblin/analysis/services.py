"""Groups open services by type and builds copy-ready host:port and URL lists."""

from __future__ import annotations

from dataclasses import dataclass, field

from portgoblin.core.models import Host, Port, ScanResult, ip_sort_key

# Order here is the display order.
GROUPS: list[tuple[str, set[str]]] = [
    ("SMB", {"microsoft-ds", "netbios-ssn", "smb"}),
    ("RDP", {"ms-wbt-server", "rdp"}),
    ("SSH", {"ssh"}),
    ("Web", set()),
    (
        "Databases",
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
            "sybase",
            "firebird",
            "gds_db",
        },
    ),
    (
        "Mail",
        {"smtp", "smtps", "submission", "pop3", "pop3s", "imap", "imaps", "lmtp"},
    ),
    ("DNS", {"domain"}),
    ("SNMP", {"snmp", "snmptrap"}),
    (
        "Directory and Kerberos",
        {
            "ldap",
            "ldaps",
            "ldapssl",
            "globalcatldap",
            "globalcatldapssl",
            "kerberos-sec",
            "kpasswd5",
        },
    ),
    (
        "File sharing",
        {"ftp", "ftps", "ftp-data", "tftp", "nfs", "mountd", "rsync", "afp", "iscsi"},
    ),
    (
        "Remote access",
        {"telnet", "vnc", "vnc-http", "x11", "login", "shell", "exec", "rlogin", "rsh", "rexec"},
    ),
    (
        "Management interfaces",
        {"asf-rmcp", "ipmi", "docker", "wsman", "wsmans", "kubernetes", "jetdirect", "snmp-mgmt"},
    ),
    ("RPC", {"msrpc", "rpcbind", "ncacn_http"}),
    ("VPN", {"isakmp", "openvpn", "pptp", "l2tp", "ipsec-nat-t"}),
]

PORT_FALLBACK = {
    ("tcp", 445): "SMB",
    ("tcp", 139): "SMB",
    ("tcp", 3389): "RDP",
    ("tcp", 22): "SSH",
    ("tcp", 53): "DNS",
    ("udp", 53): "DNS",
    ("udp", 161): "SNMP",
    ("udp", 623): "Management interfaces",
    ("tcp", 2375): "Management interfaces",
    ("tcp", 2376): "Management interfaces",
    ("tcp", 9200): "Databases",
}

HTTPS_NAMES = {"https", "https-alt", "ssl/http", "ssl/https"}


def is_web(port: Port) -> bool:
    name = (port.service.name or "").lower() if port.service else ""
    return port.protocol == "tcp" and ("http" in name) and name not in ("ncacn_http",)


def is_tls(port: Port) -> bool:
    if not port.service:
        return False
    return port.service.tunnel == "ssl" or (port.service.name or "").lower() in HTTPS_NAMES


def classify(port: Port) -> str:
    if is_web(port):
        return "Web"
    name = (port.service.name or "").lower() if port.service else ""
    for group, names in GROUPS:
        if name in names:
            return group
    fallback = PORT_FALLBACK.get((port.protocol, port.portid))
    if fallback:
        return fallback
    return f"Other ({name})" if name and name != "unknown" else "Other (unidentified)"


def display_host(host: Host, hostnames: dict[str, list[str]]) -> str:
    """Use a hostname only if the tester gave the target as a hostname."""
    names = hostnames.get(host.address) or host.user_hostnames
    return names[0] if names else host.address


def web_url(host_label: str, port: Port) -> str:
    scheme = "https" if is_tls(port) else "http"
    default = 443 if scheme == "https" else 80
    if port.portid == default:
        return f"{scheme}://{host_label}"
    return f"{scheme}://{host_label}:{port.portid}"


NO_TITLE = ("Site doesn't have a title", "Did not follow redirect", "Requested resource was")


def page_title(port: Port) -> str | None:
    """The page's own title from http-title, without what nmap adds."""
    script = port.script("http-title")
    lines = [line.strip() for line in script.output.splitlines()] if script else []
    first = next((line for line in lines if line), "")
    return first if first and not first.startswith(NO_TITLE) else None


def server_header(port: Port) -> str | None:
    script = port.script("http-server-header")
    lines = [line.strip() for line in script.output.splitlines()] if script else []
    return ", ".join(dict.fromkeys(line for line in lines if line and line != "<empty>")) or None


def web_label(port: Port) -> str:
    """What the page calls itself, for example "Login | nginx/1.24.0". Empty when unknown."""
    return " | ".join(x for x in (page_title(port), server_header(port)) if x)


def web_targets(
    result: ScanResult, hostnames: dict[str, list[str]] | None = None
) -> tuple[list[tuple[str, str]], list[str]]:
    """(URL and label for --web-targets, addresses left out).

    Every scope hostname gets its own URL, as each can be a different site. An address that
    looks like a CDN is left out unless the tester gave a hostname for it: by IP the CDN
    answers for itself, not for the client's site."""
    from portgoblin.analysis.external import is_cdn

    hostnames = hostnames or {}
    urls: dict[str, str] = {}
    left_out: list[str] = []
    for host in sorted(result.hosts.values(), key=lambda h: ip_sort_key(h.address)):
        names = hostnames.get(host.address) or host.user_hostnames
        for port in sorted(host.ports, key=lambda p: p.portid):
            if port.state != "open" or not is_web(port):
                continue
            if not names and is_cdn(host):
                if host.address not in left_out:
                    left_out.append(host.address)
                continue
            for label in names or [host.address]:
                urls.setdefault(web_url(label, port), web_label(port))
    return list(urls.items()), left_out


def web_targets_text(urls: list[tuple[str, str]]) -> str:
    """One URL per line, each under a comment line with its title and Server header."""
    lines = []
    for url, label in urls:
        if label:
            lines.append(f"# {' '.join(label.split())}")
        lines.append(url)
    return "\n".join(lines) + "\n" if lines else ""


@dataclass
class ServiceGroup:
    name: str
    entries: list[str] = field(default_factory=list)
    labels: dict[str, str] = field(default_factory=dict)  # entry -> page title and Server header


def _group_order(name: str) -> tuple[int, str]:
    for index, (group, _) in enumerate(GROUPS):
        if group == name:
            return (index, "")
    return (len(GROUPS), name)


def group_services(
    result: ScanResult, hostnames: dict[str, list[str]] | None = None
) -> list[ServiceGroup]:
    """Only confirmed open ports. UDP open|filtered is listed separately.

    Web services print as URLs using the hostname the tester gave, if any. Everything
    else prints as IP:port so it pastes straight into nmap or netexec.
    """
    hostnames = hostnames or {}
    groups: dict[str, list[tuple[tuple, str]]] = {}
    urls: dict[str, list[str]] = {}  # a hostname URL served from several addresses
    labels: dict[str, str] = {}
    for host in sorted(result.hosts.values(), key=lambda h: ip_sort_key(h.address)):
        label = display_host(host, hostnames)
        for port in sorted(host.ports, key=lambda p: (p.protocol, p.portid)):
            if port.state != "open":
                continue
            group = classify(port)
            if group == "Web":
                entry = web_url(label, port)
                urls.setdefault(entry, []).append(host.address)
                labels[entry] = labels.get(entry) or web_label(port)
                if len(urls[entry]) > 1:
                    continue
            else:
                suffix = "/udp" if port.protocol == "udp" else ""
                entry = f"{host.address}:{port.portid}{suffix}"
            sort_key = (ip_sort_key(host.address), port.protocol, port.portid)
            groups.setdefault(group, []).append((sort_key, entry))
    out = []
    for name in sorted(groups, key=_group_order):
        shown_group = ServiceGroup(name)
        for _, entry in sorted(groups[name]):
            shown = entry
            if len(urls.get(entry, [])) > 1:
                shown += f"  ({', '.join(urls[entry])})"
            shown_group.entries.append(shown)
            if labels.get(entry):
                shown_group.labels[shown] = labels[entry]
        out.append(shown_group)
    return out


def open_filtered_udp(result: ScanResult) -> list[str]:
    entries = []
    for host in sorted(result.hosts.values(), key=lambda h: ip_sort_key(h.address)):
        for port in host.ports_in_state("udp", "open|filtered"):
            entries.append(f"{host.address}:{port.portid}/udp")
    return entries
