"""The multi-host view of a run: each finding once across hosts, run-wide IDs, which hosts
look like the same box or cluster, and which hosts had nothing to report.

Used when two or more hosts have open ports. A run with one such host keeps the single host
layout (analysis.quick_wins).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace

from portgoblin.core.models import (
    ORDER,
    SEVERITIES,
    Finding,
    Host,
    Port,
    Report,
    Script,
    Status,
    bucket,
    ip_sort_key,
    merge_markdown,
    merge_text,
    worst,
)

# Findings with these statuses get a row in the overview grid.
GRID = (*SEVERITIES, Status.OBSERVATION)
# Findings with these statuses are listed in "Findings across N hosts".
LISTED = (*SEVERITIES, Status.MANUAL_CHECK, Status.OBSERVATION)


@dataclass
class Entry:
    """One finding on one host:port."""

    target: str  # host:port as the checks write it, or just the host
    address: str
    label: str  # host:port/proto
    status: Status
    observed: list[str]
    why: str
    fix: str | None
    reproduce: list[str]
    manual: list[str]
    references: list[str]
    markdown: str | None = None
    sources: list[Finding] = field(default_factory=list)  # the findings it was made from

    def result(self) -> tuple:
        """What the host observed, for "same result" comparisons."""
        return (self.status, tuple(self.observed))


@dataclass
class EstateFinding:
    prefix: str
    title: str
    bucket: str  # "finding", "ok" or "not_assessed"
    check: str
    entries: list[Entry] = field(default_factory=list)
    finding_id: str = ""

    @property
    def status(self) -> Status:
        return worst([e.status for e in self.entries])

    @property
    def addresses(self) -> list[str]:
        return sorted({e.address for e in self.entries}, key=ip_sort_key)

    def status_for(self, address: str) -> Status | None:
        statuses = [e.status for e in self.entries if e.address == address]
        return worst(statuses) if statuses else None

    @property
    def same_result(self) -> bool:
        return len({e.result() for e in self.entries}) == 1

    def clusters(self) -> list[list[Entry]]:
        """Entries with the same result together, worst first, then most hosts."""
        groups: dict[tuple, list[Entry]] = {}
        for entry in self.entries:
            groups.setdefault(entry.result(), []).append(entry)
        return sorted(
            groups.values(),
            key=lambda g: (ORDER.index(g[0].status), -len(g), ip_sort_key(g[0].address)),
        )


def _target_address(target: str) -> str:
    return target.split(":", 1)[0]


def _port_label(report: Report, target: str, reproduce: list[str]) -> str:
    address, _, port_text = target.partition(":")
    if not port_text.isdigit():
        return target
    host = report.scan.hosts.get(address)
    number = int(port_text)
    udp_first = any(" -sU" in command for command in reproduce)
    protocols = ("udp", "tcp") if udp_first else ("tcp", "udp")
    if host:
        for protocol in protocols:
            if host.port(protocol, number):
                return f"{target}/{protocol}"
    return f"{target}/{protocols[0]}"


def _own_lines(observed: str | None, target: str, all_targets: list[str]) -> list[str]:
    """Observed lines for one target, with the "target: " prefix removed. Lines that name
    no target of the finding belong to every target."""
    lines = []
    for line in (observed or "").splitlines():
        owner = next((t for t in all_targets if line.startswith(t + ": ")), None)
        if owner is None:
            lines.append(line)
        elif owner == target:
            lines.append(line[len(target) + 2 :])
    return lines


def merge_entries(entries: list[Entry]) -> list[Entry]:
    """One entry per target, at its worst level: two findings with one title can name the same
    port (two devices behind one address)."""
    by_target: dict[str, list[Entry]] = {}
    for entry in entries:
        by_target.setdefault(entry.target, []).append(entry)
    return [_merge(group) if len(group) > 1 else group[0] for group in by_target.values()]


def _merge(entries: list[Entry]) -> Entry:
    why, fix = combined(entries)
    return replace(
        entries[0],
        status=worst([e.status for e in entries]),
        observed=list(dict.fromkeys(line for e in entries for line in e.observed)),
        why=why,
        fix=fix,
        reproduce=list(dict.fromkeys(c for e in entries for c in e.reproduce)),
        manual=list(dict.fromkeys(s for e in entries for s in e.manual)),
        references=list(dict.fromkeys(r for e in entries for r in e.references)),
        markdown=merge_markdown([e.markdown for e in entries]),
        sources=[s for e in entries for s in e.sources],
    )


def combined(entries: list[Entry]) -> tuple[str, str | None]:
    """(why, fix) for entries shown together, with the text of every problem on any of them."""
    return merge_text([(e.target, source) for e in entries for source in e.sources])


def build_findings(report: Report) -> list[EstateFinding]:
    """Every finding once per prefix and title (OK and not assessed results apart), with
    one entry per host:port, numbered across the run."""
    found: dict[tuple[str, str, str], EstateFinding] = {}
    for finding in report.findings:
        key = (finding.prefix, finding.title, bucket(finding.status))
        item = found.setdefault(
            key, EstateFinding(finding.prefix, finding.title, key[2], finding.check)
        )
        targets = finding.hosts or [""]
        for target in targets:
            reproduce = _own_commands(finding, target)
            item.entries.append(
                Entry(
                    target=target,
                    address=_target_address(target),
                    label=_port_label(report, target, reproduce) if target else "",
                    status=finding.status,
                    observed=_own_lines(finding.observed, target, finding.hosts),
                    why=finding.why_it_matters,
                    fix=finding.remediation,
                    reproduce=reproduce,
                    manual=list(finding.manual_steps),
                    references=list(finding.references),
                    markdown=finding.markdown,
                    sources=[finding],
                )
            )
    findings = list(found.values())
    for item in findings:
        if item.bucket != "not_assessed":  # each reason is listed there
            item.entries = merge_entries(item.entries)
    assign_run_ids(findings)
    return findings


def _own_commands(finding: Finding, target: str) -> list[str]:
    """The reproduce commands for one target and those that name no host (searchsploit), or
    all of them when none names it."""
    port = target.removesuffix("/udp")
    if not target or not any(_mentions(c, port) for c in finding.reproduce):
        return list(finding.reproduce)
    hosts = {_target_address(t) for t in finding.hosts}
    commands = [
        c
        for c in finding.reproduce
        if _mentions(c, port) or not any(_mentions(c, host) for host in hosts)
    ]
    if f"{port}/udp" in finding.hosts:  # the same port can be there over TCP too
        udp = target.endswith("/udp")
        other = [c for c in commands if c.startswith(("nmap", "sudo")) and (" -sU" in c) != udp]
        if len(other) < len(commands):
            commands = [c for c in commands if c not in other]
    return commands or list(finding.reproduce)


def _mentions(command: str, target: str) -> bool:
    """Whether a reproduce command is for this host (and port, when it names one)."""
    address, _, port = target.partition(":")
    if not re.search(rf"(?<![\d.]){re.escape(address)}(?![\d.])", command):
        return False
    if not port:
        return True
    ports = re.search(r"-p (\S+)", command)
    if ports:
        return port in ports.group(1).split(",")
    return True


def assign_run_ids(findings: list[EstateFinding]) -> None:
    """Number per prefix, worst first, so SSH-002 is the same finding on every host."""
    by_prefix: dict[str, list[EstateFinding]] = {}
    for item in findings:
        by_prefix.setdefault(item.prefix, []).append(item)
    for prefix, items in by_prefix.items():
        ordered = sorted(items, key=lambda f: ORDER.index(f.status))
        for number, item in enumerate(ordered, start=1):
            item.finding_id = f"{prefix}-{number:03d}"


def ordered(findings: list[EstateFinding]) -> list[EstateFinding]:
    """Worst level first, then most hosts affected, then ID."""
    return sorted(findings, key=lambda f: (ORDER.index(f.status), -len(f.addresses), f.finding_id))


# Shared infrastructure


@dataclass
class Shared:
    """Hosts that look like the same box or cluster."""

    number: int
    addresses: list[str]
    reasons: list[tuple[str, list[str]]]  # (reason, addresses it covers)
    same_services: bool
    certificates: list[tuple[str, Script]]  # (port label, ssl-cert) shown once


def open_ports(host: Host) -> list[Port]:
    return sorted(
        (p for p in host.ports if p.state == "open"), key=lambda p: (p.protocol, p.portid)
    )


def _cert_keys(host: Host) -> list[tuple[str, str, Script]]:
    """(key, port label, ssl-cert) per TLS port. The key is the SHA-256 fingerprint
    from nmap's XML, or the subject, issuer and validity when only text is known."""
    keys = []
    for port in open_ports(host):
        script = port.script("ssl-cert")
        if not script or not script.output.strip():
            continue
        if script.fingerprints:
            key = script.fingerprints[0]
        else:
            fields = [
                line.strip()
                for line in script.output.splitlines()
                if line.strip().startswith(("Subject:", "Issuer:", "Not valid", "SHA-1:"))
            ]
            if len(fields) < 3:
                continue
            key = "|".join(fields)
        keys.append((key, f"{port.portid}/{port.protocol}", script))
    return keys


HOSTKEY_LINE = re.compile(r"^\s*\d+\s+([0-9a-f:]{47})\s+\((\w+)\)", re.MULTILINE)


def _host_keys(host: Host) -> list[tuple[str, str]]:
    """(fingerprint, port label) per SSH host key."""
    keys = []
    for port in open_ports(host):
        script = port.script("ssh-hostkey")
        if not script:
            continue
        found = list(script.fingerprints) or [
            f"{kind} MD5:{fp}" for fp, kind in HOSTKEY_LINE.findall(script.output)
        ]
        keys += [(fp, f"{port.portid}/{port.protocol}") for fp in found]
    return keys


def service_signature(host: Host) -> tuple | None:
    """Every open port with product and version, or None when that is too little to go on:
    fewer than two ports, or any port without a product."""
    ports = open_ports(host)
    if len(ports) < 2:
        return None
    signature = []
    for port in ports:
        service = port.service
        if not service or not service.product:
            return None
        signature.append((port.protocol, port.portid, service.product, service.version or ""))
    return tuple(signature)


def short_fingerprint(value: str) -> str:
    kind, _, digest = value.rpartition(" ")
    if len(digest) > 60:
        digest = digest[:23] + "..." + digest[-11:]
    return f"{kind} {digest}".strip()


def find_shared(report: Report, hosts: list[Host]) -> list[Shared]:
    """Groups of hosts linked by a shared certificate, SSH host key, scope hostname or the
    same full set of services and versions. The same product alone does not link hosts."""
    links: dict[tuple[str, str], set[str]] = {}
    ports: dict[tuple[str, str], list[str]] = {}
    shown: dict[tuple[str, str], str] = {}
    certs: dict[tuple[str, str], tuple[str, Script]] = {}

    def link(reason: str, key: str, address: str, port_label: str = "", text: str = "") -> None:
        links.setdefault((reason, key), set()).add(address)
        if port_label and port_label not in ports.setdefault((reason, key), []):
            ports[(reason, key)].append(port_label)
        shown.setdefault((reason, key), text or key)

    for host in hosts:
        for key, port_label, script in _cert_keys(host):
            text = (
                short_fingerprint(key)
                if key.startswith("SHA256:")
                else "same subject, issuer and validity"
            )
            link("Same TLS certificate", key, host.address, port_label, text)
            certs.setdefault(("Same TLS certificate", key), (port_label, script))
        for fingerprint, port_label in _host_keys(host):
            link(
                "Same SSH host key",
                fingerprint,
                host.address,
                port_label,
                short_fingerprint(fingerprint),
            )
        names = report.hostnames.get(host.address) or host.user_hostnames
        for name in names:
            link("Same hostname", name, host.address, text=f"{name} resolves to them")
        signature = service_signature(host)
        if signature:
            link(
                "Same services",
                repr(signature),
                host.address,
                text="the same product and version on every open port",
            )

    parent = {h.address: h.address for h in hosts}

    def root(address: str) -> str:
        while parent[address] != address:
            parent[address] = parent[parent[address]]
            address = parent[address]
        return address

    shared_links = {key: members for key, members in links.items() if len(members) > 1}
    for linked in shared_links.values():
        first, *rest = sorted(linked, key=ip_sort_key)
        for other in rest:
            parent[root(other)] = root(first)

    components: dict[str, list[str]] = {}
    for host in hosts:
        components.setdefault(root(host.address), []).append(host.address)
    groups = []
    for members in components.values():
        if len(members) < 2:
            continue
        members = sorted(members, key=ip_sort_key)
        reasons = []
        same_services = False
        shown_certs = []
        for (reason, key), covered in shared_links.items():
            if not covered <= set(members):
                continue
            if reason == "Same services":
                same_services = covered == set(members)
            if (reason, key) in certs:
                shown_certs.append(certs[(reason, key)])
            on = ports.get((reason, key))
            detail = (", ".join(on) + ", " if on else "") + shown[(reason, key)]
            reasons.append((f"{reason}: {detail}", sorted(covered, key=ip_sort_key)))
        order = ["Same TLS", "Same SSH", "Same hostname", "Same services"]
        reasons.sort(key=lambda r: next(i for i, p in enumerate(order) if r[0].startswith(p)))
        groups.append(Shared(0, members, reasons, same_services, shown_certs))
    groups.sort(key=lambda g: ip_sort_key(g.addresses[0]))
    for number, group in enumerate(groups, start=1):
        group.number = number
    return groups


# Hosts with nothing to show


def ip_ranges(addresses: list[str]) -> str:
    """ "10.0.0.1-4, 10.0.0.9" for a sorted list of addresses."""
    ips = sorted({ipaddress.IPv4Address(a) for a in addresses})
    parts: list[str] = []
    if not ips:
        return ""
    start = previous = ips[0]
    for ip in ips[1:]:
        if int(ip) != int(previous) + 1:
            parts.append(_range(start, previous))
            start = ip
        previous = ip
    parts.append(_range(start, previous))
    return ", ".join(parts)


def _range(start: ipaddress.IPv4Address, end: ipaddress.IPv4Address) -> str:
    if start == end:
        return str(start)
    first, last = str(start).split("."), str(end).split(".")
    if first[:3] == last[:3]:
        return f"{start}-{last[3]}"
    return f"{start}-{end}"


@dataclass
class Quiet:
    """Hosts with no open ports, and hosts that were down or skipped, with the reason."""

    no_ports: list[str] = field(default_factory=list)
    no_ports_note: str = ""
    down: list[tuple[str, str]] = field(default_factory=list)  # (addresses, reason)


def quiet_hosts(report: Report, with_ports: list[str]) -> Quiet:
    quiet = Quiet()
    shown = set(with_ports)
    live = {h.address for h in report.scan.live_hosts()}
    external = report.mode == "external"
    no_ports = [a for a in live if a not in shown]
    down: list[str] = []
    for address, host in report.scan.hosts.items():
        if address in shown or address in live:
            continue
        if host.status == "down":
            down.append(address)
        else:
            no_ports.append(address)
    for address in report.scope_ips:
        if address in shown or address in live or address in report.scan.hosts:
            continue
        (no_ports if external else down).append(address)
    quiet.no_ports = sorted(set(no_ports), key=ip_sort_key)
    if external and quiet.no_ports:
        quiet.no_ports_note = "-Pn: down, or filtering every port"
    if report.interrupted and quiet.no_ports:
        quiet.no_ports_note = "run interrupted: some may not have been scanned"
    if down:
        reason = "no reply to host discovery" if report.source == "scan" else "nmap: host down"
        quiet.down.append((ip_ranges(down), reason))
    if report.excluded_ips:
        quiet.down.append((ip_ranges(report.excluded_ips), "excluded (--exclude)"))
    return quiet


# The whole view


@dataclass
class Estate:
    hosts: list[Host]  # hosts with open ports, the columns of the grid
    findings: list[EstateFinding]
    shared: list[Shared]
    quiet: Quiet

    @property
    def listed(self) -> list[EstateFinding]:
        return ordered([f for f in self.findings if f.status in LISTED])

    @property
    def grid(self) -> list[EstateFinding]:
        return [f for f in self.listed if f.status in GRID]

    @property
    def passed(self) -> list[EstateFinding]:
        return sorted((f for f in self.findings if f.bucket == "ok"), key=lambda f: f.finding_id)

    @property
    def not_assessed(self) -> list[EstateFinding]:
        return sorted(
            (f for f in self.findings if f.bucket == "not_assessed"), key=lambda f: f.finding_id
        )

    def counts(self) -> dict[Status, int]:
        counts: dict[Status, int] = {}
        for item in self.findings:
            counts[item.status] = counts.get(item.status, 0) + 1
        return counts

    def group_of(self, address: str) -> Shared | None:
        return next((g for g in self.shared if address in g.addresses), None)

    def host_findings(self, address: str) -> list[tuple[EstateFinding, Status]]:
        out = []
        for item in self.listed:
            status = item.status_for(address)
            if status is not None:
                out.append((item, status))
        return out


def hosts_with_ports(report: Report) -> list[Host]:
    return [h for h in report.scan.live_hosts() if open_ports(h)]


def is_multi_host(report: Report) -> bool:
    return len(hosts_with_ports(report)) >= 2


def build_estate(report: Report) -> Estate:
    hosts = hosts_with_ports(report)
    findings = build_findings(report)
    addresses = [h.address for h in hosts]
    return Estate(hosts, findings, find_shared(report, hosts), quiet_hosts(report, addresses))
