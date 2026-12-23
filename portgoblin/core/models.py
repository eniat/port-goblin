"""Data models for scan results and findings."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class Status(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    OBSERVATION = "observation"
    MANUAL_CHECK = "manual_check"
    OK = "ok"
    NOT_ASSESSED = "not_assessed"


# Reportable severities, worst first. OBSERVATION is context, not a finding to report.
SEVERITIES = (Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW, Status.INFO)
# Display and numbering order.
ORDER = [*SEVERITIES, Status.MANUAL_CHECK, Status.OBSERVATION, Status.NOT_ASSESSED, Status.OK]


def worst(statuses: list[Status]) -> Status:
    return min(statuses, key=ORDER.index)


def cvss_level(score: float) -> Status:
    """CVSS bands: 9 and over CRITICAL, 7 HIGH, 4 MEDIUM, anything lower LOW."""
    if score >= 9:
        return Status.CRITICAL
    if score >= 7:
        return Status.HIGH
    if score >= 4:
        return Status.MEDIUM
    return Status.LOW


class Reason(BaseModel):
    """Why one problem of a grouped finding matters and how to fix it."""

    name: str  # the problem, for example "TLS 1.0 offered"
    why: str
    fix: str | None = None


# Starts the last line of why_it_matters when a tool's own rating set the level.
RATING = "Rating: "


class Finding(BaseModel):
    prefix: str  # for example SMB; IDs are numbered per prefix when the report is built
    check: str
    title: str
    status: Status
    hosts: list[str] = Field(default_factory=list)
    observed: str | None = None
    why_it_matters: str
    remediation: str | None = None
    reproduce: list[str] = Field(default_factory=list)
    manual_steps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    finding_id: str = ""
    # A table to paste into a report, as Markdown. Version findings (VER, EOL) carry one; the
    # HTML report shows it with a Copy button and --json carries it. Not in the terminal.
    markdown: str | None = None
    # Grouped findings only: the problems why_it_matters and remediation were written from, so
    # that merging ports with different problems keeps the text of each.
    reasons: list[Reason] = Field(default_factory=list)
    # Level per host and port, when merging joined more than one level.
    levels: dict[str, Status] = Field(default_factory=dict)


def bucket(status: Status) -> str:
    """OK and NOT ASSESSED results are kept apart from findings with the same title."""
    if status in (Status.OK, Status.NOT_ASSESSED):
        return status.value
    return "finding"


def named(texts: list[tuple[str, str]]) -> str:
    """(problem, text) pairs as distinct lines, each after the problems it is for. One text for
    every problem needs no name."""
    problems: dict[str, list[str]] = {}
    for name, text in texts:
        names = problems.setdefault(text, [])
        if name not in names:
            names.append(name)
    if len(problems) == 1:
        return next(iter(problems))
    return "\n".join(f"{', '.join(names)}: {text}" for text, names in problems.items())


def merge_lines(texts: list[str]) -> str:
    """Every distinct line once, in order. Lines that end all the texts stay at the end."""
    blocks = [text.splitlines() for text in dict.fromkeys(texts) if text]
    end: list[str] = []
    while len(blocks) > 1 and all(blocks) and len({block[-1] for block in blocks}) == 1:
        end.insert(0, blocks[0][-1])
        blocks = [block[:-1] for block in blocks]
    return "\n".join(dict.fromkeys([line for block in blocks for line in block] + end))


def merge_markdown(tables: list[str | None]) -> str | None:
    """Tables with the same columns as one, each row once."""
    rows: list[str] = []
    for table in tables:
        lines = (table or "").splitlines()
        rows += lines[:2] if not rows else []
        rows += [line for line in lines[2:] if line not in rows]
    return "\n".join(rows) or None


def merge_text(parts: list[tuple[str, Finding]]) -> tuple[str, str | None]:
    """(why it matters, fix) for findings shown as one: parts is where each was found and the
    finding. The problems of grouped findings are named; other text is kept once per line."""
    first = parts[0][1]
    if all(
        (f.why_it_matters, f.remediation) == (first.why_it_matters, first.remediation)
        for _, f in parts
    ):
        return first.why_it_matters, first.remediation
    reasons = [reason for _, finding in parts for reason in finding.reasons]
    fixes = [(r.name, r.fix) for r in reasons if r.fix]
    ratings: dict[str, list[str]] = {}  # rating line -> where it was given
    others = []
    for where, finding in parts:
        text = finding.why_it_matters
        if finding.reasons:
            text = text.removeprefix(named([(r.name, r.why) for r in finding.reasons]))
        lines = text.splitlines()
        for line in lines:
            if line.startswith(RATING):
                ratings.setdefault(line.removeprefix(RATING), []).append(where)
        others.append("\n".join(x for x in lines if x and not x.startswith(RATING)))
    why = [
        named([(r.name, r.why) for r in reasons]) if reasons else "",
        merge_lines(others),
        *(
            (RATING if len(ratings) == 1 else f"Rating on {', '.join(dict.fromkeys(where))}: ")
            + line
            for line, where in ratings.items()
        ),
    ]
    fix = [
        named(fixes) if fixes else "",
        merge_lines([f.remediation or "" for _, f in parts if not f.reasons]),
    ]
    return "\n".join(x for x in why if x), "\n".join(x for x in fix if x) or None


def merge_findings(findings: list[Finding]) -> Finding:
    """Findings with one title as one, at the worst level, with every host and all the text."""
    merged = findings[0].model_copy(deep=True)
    if len(findings) == 1:
        return merged
    merged.status = worst([f.status for f in findings])
    for name in ("hosts", "reproduce", "manual_steps", "references"):
        items = [item for finding in findings for item in getattr(finding, name)]
        setattr(merged, name, list(dict.fromkeys(items)))
    merged.observed = merge_lines([f.observed or "" for f in findings]) or None
    merged.markdown = merge_markdown([f.markdown for f in findings])
    merged.why_it_matters, merged.remediation = merge_text(
        [(", ".join(f.hosts), f) for f in findings]
    )
    merged.reasons = [reason for finding in findings for reason in finding.reasons]
    levels: dict[str, Status] = {}
    for finding in findings:
        for host in finding.hosts:
            levels[host] = worst([finding.status, levels.get(host, finding.status)])
    merged.levels = levels if len(set(levels.values())) > 1 else {}
    return merged


def group_findings(findings: list[Finding]) -> list[Finding]:
    """Merge findings with the same prefix and title into one result listing every host, at the
    worst level. OK and NOT ASSESSED results are merged apart from it.

    Order of first appearance is kept. Hosts, reproduce commands, manual steps and
    references are combined without duplicates, and so are the lines of `observed`
    (checks write one line per host there, so per-host detail survives grouping).
    """
    grouped: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in findings:
        key = (finding.prefix, finding.title, bucket(finding.status))
        grouped.setdefault(key, []).append(finding)
    return [merge_findings(group) for group in grouped.values()]


def assign_ids(findings: list[Finding]) -> list[Finding]:
    """Number findings per prefix in ORDER, so the lowest IDs per prefix are the worst.

    Within one level the order of first appearance is kept. Returns the findings sorted the
    same way, prefix by prefix."""
    by_prefix: dict[str, list[Finding]] = {}
    for finding in findings:
        by_prefix.setdefault(finding.prefix, []).append(finding)
    ordered: list[Finding] = []
    for prefix in sorted(by_prefix):
        group = sorted(by_prefix[prefix], key=lambda f: ORDER.index(f.status))
        for number, finding in enumerate(group, start=1):
            finding.finding_id = f"{prefix}-{number:03d}"
        ordered += group
    return ordered


class CheckRecord(BaseModel):
    """What a follow-up check sent, and what came back."""

    target: str
    check: str
    sent: str
    result: str


class Script(BaseModel):
    script_id: str
    output: str = ""
    # Certificate and host key fingerprints read from nmap's XML (ssl-cert, ssh-hostkey),
    # for example "SHA256:3D:C2:..." or "ED25519 SHA256:abc...". Used to spot shared boxes.
    fingerprints: list[str] = Field(default_factory=list)
    # ssl-cert only: the certificate read from nmap's XML, under the names its text output
    # uses ("Issuer", "Public Key bits"). The text leaves the issuer, key and signature out
    # unless ssl-cert was named on the command line; the XML always has them.
    fields: dict[str, str] = Field(default_factory=dict)


class Service(BaseModel):
    name: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    tunnel: str | None = None
    method: str | None = None
    conf: int | None = None
    cpes: list[str] = Field(default_factory=list)

    @property
    def label(self) -> str:
        """Product and version for display, falling back to the service name."""
        parts = [p for p in (self.product, self.version) if p]
        if parts:
            return " ".join(parts)
        return self.name or "unknown"


class Port(BaseModel):
    protocol: str
    portid: int
    state: str
    reason: str | None = None
    service: Service | None = None
    scripts: list[Script] = Field(default_factory=list)
    # True when nmap's default scripts ran against this port (-sC, -A or --script default),
    # so a default-category script with no output ran and found nothing.
    default_scripts: bool = False

    def script(self, script_id: str) -> Script | None:
        return next((s for s in self.scripts if s.script_id == script_id), None)

    @property
    def key(self) -> tuple[str, int]:
        return (self.protocol, self.portid)

    def label_on(self, host: Host) -> str:
        return f"{host.address}:{self.portid}" + ("/udp" if self.protocol == "udp" else "")

    def detail_score(self) -> int:
        """How much detail this record carries, used when merging scans."""
        score = 0
        if self.service:
            if self.service.method == "probed":
                score += 4
            if self.service.product:
                score += 2
            if self.service.version:
                score += 1
            if self.service.cpes:
                score += 1
        score += min(len(self.scripts), 5)
        return score


class PortStates(BaseModel):
    """Ports nmap counts together and does not list, for example "closed" for 1-21,23-1000."""

    protocol: str
    state: str
    ports: str  # as nmap writes them: "1-21,23-1000"

    def covers(self, portid: int) -> bool:
        for part in self.ports.split(","):
            start, _, end = part.partition("-")
            if start.isdigit() and int(start) <= portid <= int(end or start):
                return True
        return False


class Host(BaseModel):
    address: str
    status: str = "unknown"
    status_reason: str | None = None
    mac: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    user_hostnames: list[str] = Field(default_factory=list)
    ports: list[Port] = Field(default_factory=list)
    scripts: list[Script] = Field(default_factory=list)
    unlisted: list[PortStates] = Field(default_factory=list)

    def script(self, script_id: str) -> Script | None:
        return next((s for s in self.scripts if s.script_id == script_id), None)

    def state_of(self, protocol: str, portid: int) -> str | None:
        """A port's state, listed or not. None when it was not scanned."""
        port = self.port(protocol, portid)
        if port:
            return port.state
        return next(
            (u.state for u in self.unlisted if u.protocol == protocol and u.covers(portid)), None
        )

    def port(self, protocol: str, portid: int) -> Port | None:
        return next((p for p in self.ports if p.key == (protocol, portid)), None)

    def is_responsive(self) -> bool:
        """Up for a real reason (not just -Pn), or with any open port."""
        if self.status == "up" and self.status_reason != "user-set":
            return True
        return any(p.state == "open" for p in self.ports)

    def ports_in_state(self, protocol: str, state: str) -> list[Port]:
        return sorted(
            (p for p in self.ports if p.protocol == protocol and p.state == state),
            key=lambda p: p.portid,
        )

    def merge(self, other: Host) -> None:
        if _status_rank(other) > _status_rank(self):
            self.status = other.status
            self.status_reason = other.status_reason
        self.mac = self.mac or other.mac
        for name in other.hostnames:
            if name not in self.hostnames:
                self.hostnames.append(name)
        for name in other.user_hostnames:
            if name not in self.user_hostnames:
                self.user_hostnames.append(name)
        by_key = {p.key: i for i, p in enumerate(self.ports)}
        for port in other.ports:
            index = by_key.get(port.key)
            if index is None:
                by_key[port.key] = len(self.ports)
                self.ports.append(port)
            else:
                old = self.ports[index]
                keep, extra = (
                    (port, old) if port.detail_score() >= old.detail_score() else (old, port)
                )
                keep = keep.model_copy(deep=True)
                known = {s.script_id for s in keep.scripts}
                keep.scripts += [s for s in extra.scripts if s.script_id not in known]
                keep.default_scripts = keep.default_scripts or extra.default_scripts
                self.ports[index] = keep
        known = {s.script_id for s in self.scripts}
        for script in other.scripts:
            if script.script_id not in known:
                self.scripts.append(script)
        self.unlisted += [u for u in other.unlisted if u not in self.unlisted]


def _status_rank(host: Host) -> int:
    if host.status == "up":
        return 2 if host.status_reason == "user-set" else 3
    return 1 if host.status == "down" else 0


class ScanResult(BaseModel):
    hosts: dict[str, Host] = Field(default_factory=dict)
    sources: list[str] = Field(default_factory=list)
    nmap_versions: list[str] = Field(default_factory=list)
    parse_errors: list[str] = Field(default_factory=list)

    def merge(self, other: ScanResult) -> None:
        for address, host in other.hosts.items():
            if address in self.hosts:
                self.hosts[address].merge(host)
            else:
                self.hosts[address] = host.model_copy(deep=True)
        for field in ("sources", "nmap_versions", "parse_errors"):
            merged = getattr(self, field)
            for item in getattr(other, field):
                if item not in merged:
                    merged.append(item)

    def apply_hostnames(self, hostnames: dict[str, list[str]]) -> None:
        """Record the scope hostnames each address came from (nmap was given the IPs)."""
        for address, names in hostnames.items():
            host = self.hosts.get(address)
            if host is None:
                continue
            for name in names:
                if name not in host.user_hostnames:
                    host.user_hostnames.append(name)
                if name not in host.hostnames:
                    host.hostnames.append(name)

    def live_hosts(self) -> list[Host]:
        """Hosts that answered discovery or have an open port. With -Pn every host is
        reported up (reason user-set), so that alone does not count."""
        live = [h for h in self.hosts.values() if h.is_responsive()]
        return sorted(live, key=lambda h: ip_sort_key(h.address))

    def count_ports(self, protocol: str, state: str) -> int:
        return sum(len(h.ports_in_state(protocol, state)) for h in self.hosts.values())


def ip_sort_key(address: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in address.split("."))
    except ValueError:
        return (999,)


class VersionCve(BaseModel):
    cve_id: str
    cvss: float | None = None
    cvss_label: str = "-"
    kev: bool = False
    epss: float | None = None
    exploits: list[str] = Field(default_factory=list)  # "EDB-ID title"
    metasploit: list[str] = Field(default_factory=list)


class VersionRow(BaseModel):
    """Version intelligence for one host:port. Always version-based and unconfirmed."""

    target: str
    service: str
    cpes: list[str] = Field(default_factory=list)
    cves: list[VersionCve] = Field(default_factory=list)
    possible_exploits: list[str] = Field(default_factory=list)  # title-only matches
    eol: str | None = None
    notes: list[str] = Field(default_factory=list)
    # "ok" when NVD (or its cache) answered for every CPE of the row, "partial" when only
    # some answered, "failed" when none did: then no CVE count can be given.
    cve_lookup: str = "ok"
    # Sources that did not answer for this run, so their columns are unknown, not empty.
    unchecked: list[str] = Field(default_factory=list)
    # For the report table: the product and version as nmap reported them, the newest
    # release endoflife.date lists for the product, and whether this release is end of life.
    product: str | None = None
    version: str | None = None
    latest: str | None = None
    unsupported: bool = False  # the port's own product is an end-of-life release
    # Where latest came from: the Vulnerable versions cell ("10.6p2 (2026-07-01, GitHub
    # openssh/openssh-portable)"), and whether it is only a release known to exist.
    latest_cell: str | None = None
    latest_at_least: bool = False
    successor: str | None = None  # the product that replaced this one
    # True when a newer upstream release exists. Upstream only: distro builds backport fixes.
    outdated: bool | None = None
    # The end-of-life component, which can be a part of the service (PHP on Apache httpd).
    eol_software: str | None = None
    eol_version: str | None = None
    eol_latest: str | None = None
    # Fix lines per CPE, "Apache httpd: upgrade to 2.4.72 or later: https://...", the CPE each
    # CVE matched, and the end-of-life component's CPE. Used to build the findings.
    fixes: dict[str, str] = Field(default_factory=dict)
    cve_cpes: dict[str, str] = Field(default_factory=dict)
    eol_cpe: str | None = None

    @property
    def cves_checked(self) -> bool:
        return self.cve_lookup == "ok"

    @property
    def kev_count(self) -> int:
        return sum(1 for c in self.cves if c.kev)

    @property
    def max_epss(self) -> float | None:
        scores = [c.epss for c in self.cves if c.epss is not None]
        return max(scores) if scores else None

    @property
    def exploit_count(self) -> int:
        return len({e for c in self.cves for e in c.exploits})

    @property
    def metasploit_count(self) -> int:
        return len({m for c in self.cves for m in c.metasploit})

    @property
    def level(self) -> Status | None:
        """Worst CVSS band of the row's CVEs; MANUAL CHECK when none has a score."""
        scores = [c.cvss for c in self.cves if c.cvss is not None]
        if scores:
            return cvss_level(max(scores))
        if self.cves:
            return Status.MANUAL_CHECK
        if self.cve_lookup == "failed":
            # Offline title matches need a person; with none, nothing was assessed.
            return Status.MANUAL_CHECK if self.possible_exploits else Status.NOT_ASSESSED
        return None


class PortChange(BaseModel):
    """One port in --compare."""

    change: str  # new, closed, changed or not checked
    host: str
    port: int
    protocol: str
    before: str | None = None  # the service in the earlier scan
    after: str | None = None
    note: str | None = None

    @property
    def target(self) -> str:
        return f"{self.host}:{self.port}" + ("/udp" if self.protocol == "udp" else "")


class FindingChange(BaseModel):
    """One finding on one host and port in --compare."""

    change: str  # new, fixed, still present or not checked
    title: str
    status: Status
    check: str
    host: str
    port: int | None = None
    protocol: str | None = None
    finding_id: str | None = None  # in this run
    note: str | None = None

    @property
    def target(self) -> str:
        if self.port is None:
            return self.host
        return f"{self.host}:{self.port}" + ("/udp" if self.protocol == "udp" else "")


class Comparison(BaseModel):
    """What changed since an earlier scan (--compare)."""

    file: str
    version: str | None = None  # the PortGoblin that wrote it
    generated: str | None = None
    warnings: list[str] = Field(default_factory=list)
    ports: list[PortChange] = Field(default_factory=list)
    findings: list[FindingChange] = Field(default_factory=list)


class Report(BaseModel):
    source: str  # "scan" or "import"
    mode: str | None = None
    timing: str | None = None
    targets: list[str] = Field(default_factory=list)
    host_count: int | None = None
    excluded_count: int = 0
    scope_ips: list[str] = Field(default_factory=list)  # every address in scope (scan mode)
    excluded_ips: list[str] = Field(default_factory=list)
    max_rate: int | None = None
    imported_files: list[str] = Field(default_factory=list)
    scan: ScanResult
    hostnames: dict[str, list[str]] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    duration_seconds: float | None = None
    interrupted: bool = False
    run_id: str | None = None
    tcp_scanned: bool = True
    udp_scanned: bool = True
    top_udp: int | None = None  # scan mode
    ipv6: dict[str, list[str]] = Field(default_factory=dict)  # scope hostname -> not scanned
    checks_run: bool = False
    # "SSH 10.0.0.5:22" for every port a follow-up check looked at, so --compare can tell a
    # fixed finding from one that was not checked.
    checked: set[str] = Field(default_factory=set)
    check_log: list[CheckRecord] = Field(default_factory=list)
    intel_run: bool = False
    version_rows: list[VersionRow] = Field(default_factory=list)
    intel_missing: list[str] = Field(default_factory=list)  # sources that did not answer
    intel_notes: list[str] = Field(default_factory=list)  # for example cached copies used
    comparison: Comparison | None = None
