"""--json and --html: the same results as the terminal, as one file for the whole run.

The layout follows ProbeGoblin's exports: one entry per host in "targets", each with its
findings in one module per check prefix. Finding IDs are the ones the terminal and --save
show for the same run, and everything passes through the same mask as --save."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from rich.style import Style
from rich.terminal_theme import TerminalTheme

from portgoblin import __version__
from portgoblin.analysis import estate as est
from portgoblin.analysis.compare import FINDING_CHANGES, PORT_CHANGES
from portgoblin.analysis.quick_wins import sections
from portgoblin.analysis.services import page_title, server_header, web_label
from portgoblin.core.models import ORDER, Host, Report, Status, VersionRow, ip_sort_key
from portgoblin.output import markdown
from portgoblin.output.estate import cert_summary
from portgoblin.output.terminal import (
    FINDING_CHANGE_COLUMNS,
    PORT_CHANGE_COLUMNS,
    STATUS_STYLE,
    _intel_cells,
    change_counts,
    compared_with,
    finding_change_rows,
    latest_cell,
    mask_secrets,
    port_change_rows,
)

SCHEMA = 1
URL = re.compile(r"https?://\S+")
LABEL_RE = re.compile(r"^(?P<host>[^:]+)(?::(?P<port>\d+))?(?:/(?P<proto>tcp|udp))?$")
OFFLINE_CVE_RE = re.compile(r"EDB (\d+) .*?(?:\((CVE-[^)]*)\))?$")


def _generated() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _masked(value):
    """Every string in the structure, masked as --save masks it."""
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, list):
        return [_masked(item) for item in value]
    if isinstance(value, dict):
        return {key: _masked(item) for key, item in value.items()}
    return value


def stable_key(prefix: str, check: str, title: str, status: Status) -> str:
    """A key for the kind of finding that never holds a host, port or version.

    Most titles are fixed text, so the check plus the title is stable. Version findings
    put the product and version in their titles, so they get fixed keys instead."""
    if prefix == "EOL":
        return "end-of-life/end-of-life-software"
    if prefix == "VER" and status is not Status.NOT_ASSESSED:
        if title.endswith(": Exploit-DB title matches, CVEs not checked"):
            return "version-intelligence/exploit-db-title-matches"
        if title == "Outdated services":
            return "version-intelligence/outdated-services"
        return "version-intelligence/kev-or-metasploit"
    slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return f"{check.replace(' ', '-')}/{slug}"


# The results, one instance per finding per host:port


@dataclass
class Instance:
    """One finding on one host:port (or on the run, when it names no host)."""

    item: est.EstateFinding
    entry: est.Entry
    finding_id: str

    @property
    def status(self) -> Status:
        return self.entry.status


@dataclass
class Results:
    report: Report
    items: list[est.EstateFinding]
    instances: list[Instance] = field(default_factory=list)
    multi: bool = False

    def for_host(self, address: str) -> list[Instance]:
        return [i for i in self.instances if i.entry.address == address]

    @property
    def run_wide(self) -> list[Instance]:
        return [i for i in self.instances if not i.entry.target]


def _merge(entries: list[est.Entry]) -> list[est.Entry]:
    """One entry per target and level: checks can report one host:port twice."""
    merged: dict[tuple[str, Status], est.Entry] = {}
    for entry in entries:
        key = (entry.target, entry.status)
        if key not in merged:
            merged[key] = entry
            continue
        kept = merged[key]
        for name in ("observed", "reproduce", "manual", "references"):
            items = getattr(kept, name)
            items.extend(x for x in getattr(entry, name) if x not in items)
        kept.markdown = kept.markdown or entry.markdown
    return list(merged.values())


def collect(report: Report) -> Results:
    """Every finding with the ID the terminal shows for it.

    Several hosts: the run-wide IDs of the multi-host layout. One host: the per-level IDs
    of the single host layout, which can give one title two IDs at two levels."""
    items = est.build_findings(report)
    multi = est.is_multi_host(report)
    single_ids = {
        (f.prefix, f.title, f.status): f.finding_id for f in sections(report.findings).all
    }
    results = Results(report, items, multi=multi)
    for item in est.ordered(items):
        item.entries = _merge(item.entries)
        for entry in item.entries:
            finding_id = (
                item.finding_id
                if multi
                else single_ids.get((item.prefix, item.title, entry.status), item.finding_id)
            )
            results.instances.append(Instance(item, entry, finding_id))
    return results


def _sort(instances: list[Instance]) -> list[Instance]:
    return sorted(instances, key=lambda i: (ORDER.index(i.status), i.finding_id, i.entry.label))


def counts(instances: list[Instance]) -> dict[Status, int]:
    """Per level, how many findings (one per ID, however many ports it is on)."""
    seen: set[tuple[str, Status]] = set()
    out: dict[Status, int] = {}
    for instance in instances:
        key = (instance.finding_id, instance.status)
        if key not in seen:
            seen.add(key)
            out[instance.status] = out.get(instance.status, 0) + 1
    return out


# JSON


def _port_of(report: Report, instance: Instance) -> tuple[int | None, str | None, str | None]:
    match = LABEL_RE.match(instance.entry.label or "")
    if not match or not match.group("port"):
        return None, None, None
    port = int(match.group("port"))
    protocol = match.group("proto") or "tcp"
    host = report.scan.hosts.get(instance.entry.address)
    found = host.port(protocol, port) if host else None
    service = None
    if found and found.service:
        service = found.service.label
    return port, protocol, service


def _row_for(report: Report, target: str) -> VersionRow | None:
    return next((r for r in report.version_rows if r.target == target), None)


def _cves(report: Report, instance: Instance) -> list[dict]:
    if instance.item.prefix not in ("VER", "EOL") or not instance.entry.target:
        return []
    row = _row_for(report, instance.entry.target)
    if row and row.cves:
        return [
            {
                "cve": c.cve_id,
                "cvss": c.cvss,
                "epss": c.epss,
                "kev": c.kev,
                "exploitdb": [e.split(" ", 1)[0] for e in c.exploits],
                "metasploit": list(c.metasploit),
            }
            for c in row.cves
        ]
    # Offline title matches: the CVE IDs Exploit-DB lists, with no score.
    out: dict[str, dict] = {}
    for line in instance.entry.observed:
        match = OFFLINE_CVE_RE.search(line)
        if not match or not match.group(2):
            continue
        for cve in (c.strip() for c in match.group(2).split(",")):
            item = out.setdefault(
                cve,
                {
                    "cve": cve,
                    "cvss": None,
                    "epss": None,
                    "kev": False,
                    "exploitdb": [],
                    "metasploit": [],
                },
            )
            item["exploitdb"].append(match.group(1))
    return list(out.values())


def finding_json(report: Report, instance: Instance) -> dict:
    item, entry = instance.item, instance.entry
    port, protocol, service = _port_of(report, instance)
    return {
        "finding_id": instance.finding_id,
        "title": item.title,
        "status": entry.status.value,
        "affected_url": entry.target,
        "observed": "\n".join(entry.observed) or None,
        "expected": None,
        "why_it_matters": entry.why,
        "remediation": entry.fix,
        "reproduce": list(entry.reproduce),
        "manual_steps": list(entry.manual),
        "references": list(entry.references),
        "check": stable_key(item.prefix, item.check, item.title, entry.status),
        "prefix": item.prefix,
        "hosts": [e.target for e in item.entries if e.target],
        "port": port,
        "protocol": protocol,
        "service": service,
        "cves": _cves(report, instance),
        # A table to paste into a report (version findings), or null.
        "markdown": entry.markdown,
    }


@dataclass
class Table:
    """A table under a module, as ProbeGoblin's exports carry them."""

    title: str
    columns: list[str]
    rows: list[list[str]]
    caption: str | None = None
    # First column names a group: left blank where it repeats the row above.
    grouped: bool = False

    def as_dict(self) -> dict:
        return {
            "title": self.title,
            "columns": self.columns,
            "rows": self.rows,
            "caption": self.caption,
        }


VERSION_COLUMNS = [
    "Host:Port",
    "Service",
    "Level",
    "CVEs",
    "KEV",
    "EPSS",
    "Exploit-DB",
    "Metasploit",
    "End of life",
    "Latest",
]


def version_table(rows: list[VersionRow]) -> Table | None:
    if not rows:
        return None
    body = []
    for row in rows:
        level = STATUS_STYLE[row.level][0] if row.level else "-"
        body.append([row.target, row.service, level, *_intel_cells(row), latest_cell(row)])
    notes = sorted({n for r in rows for n in r.notes})
    return Table(
        "Vulnerable versions",
        VERSION_COLUMNS,
        body,
        "; ".join(notes) or None,
    )


def _modules(report: Report, instances: list[Instance], address: str | None) -> list[dict]:
    by_prefix: dict[str, list[Instance]] = {}
    for instance in _sort(instances):
        by_prefix.setdefault(instance.item.prefix, []).append(instance)
    rows = [r for r in report.version_rows if address and r.target.split(":")[0] == address]
    table = version_table(rows)
    if table and "VER" not in by_prefix:
        by_prefix["VER"] = []
    modules = []
    for prefix in sorted(by_prefix):
        modules.append(
            {
                "module": prefix,
                "findings": [finding_json(report, i) for i in by_prefix[prefix]],
                "tables": [table.as_dict()] if prefix == "VER" and table else [],
            }
        )
    return modules


@dataclass
class HostInfo:
    address: str
    host: Host | None
    skipped_reason: str | None
    hostnames: list[str]

    @property
    def target(self) -> str:
        user = self.host.user_hostnames if self.host else []
        return user[0] if user else self.address


def hosts(report: Report) -> list[HostInfo]:
    """Every host in the run: scanned, then in scope but not scanned, then excluded."""
    out: dict[str, HostInfo] = {}
    down = "no reply to host discovery" if report.source == "scan" else "nmap: host down"
    for address, host in report.scan.hosts.items():
        names = list(dict.fromkeys(host.user_hostnames + host.hostnames))
        names += [n for n in report.hostnames.get(address, []) if n not in names]
        reason = down if host.status == "down" else None
        out[address] = HostInfo(address, host, reason, names)
    for address in report.scope_ips:
        if address not in out:
            reason = None if report.mode == "external" else down
            out[address] = HostInfo(address, None, reason, report.hostnames.get(address, []))
    for address in report.excluded_ips:
        out.setdefault(address, HostInfo(address, None, "excluded (--exclude)", []))
    return sorted(out.values(), key=lambda h: ip_sort_key(h.address))


def _ports(host: Host | None) -> list[dict]:
    if host is None:
        return []
    return [
        {
            "protocol": p.protocol,
            "portid": p.portid,
            "state": p.state,
            "service": {
                "name": p.service.name if p.service else None,
                "product": p.service.product if p.service else None,
                "version": p.service.version if p.service else None,
                "cpes": list(p.service.cpes) if p.service else [],
            },
            "title": page_title(p),
            "server": server_header(p),
        }
        for p in sorted(host.ports, key=lambda p: (p.protocol, p.portid))
    ]


def _options(report: Report) -> dict:
    """What the run covered, so --compare can say when two runs differ."""
    return {
        "tcp": report.tcp_scanned,
        "udp": report.udp_scanned,
        "top_udp": report.top_udp,
        "checks": report.checks_run,
        "intel": report.intel_run,
    }


def document(report: Report) -> dict:
    results = collect(report)
    targets = []
    for info in hosts(report):
        mine = results.for_host(info.address)
        targets.append(
            {
                "target": info.target,
                "host": info.address,
                "ips": [info.address],
                "hostnames": info.hostnames,
                "skipped_reason": info.skipped_reason,
                "counts": {s.value: n for s, n in counts(mine).items()},
                "ports": _ports(info.host),
                "modules": _modules(report, mine, info.address),
            }
        )
    run_wide = results.run_wide
    return {
        "tool": "PortGoblin",
        "version": __version__,
        "schema": SCHEMA,
        "generated": _generated(),
        "levels": [s.value for s in ORDER],
        "mode": report.mode or "external",
        "scope": list(report.scope_ips) or [h.address for h in hosts(report)],
        "excluded": list(report.excluded_ips),
        # The --max-rate the run kept to, so tools that rerun checks can keep to it too.
        "max_rate": report.max_rate,
        "targets": targets,
        # Results about the run itself (a source that did not answer), with no host.
        "findings": [finding_json(report, i) for i in _sort(run_wide)],
        "options": _options(report),
        "ipv6_not_scanned": report.ipv6,
        # --compare, or null.
        "comparison": report.comparison.model_dump(mode="json") if report.comparison else None,
    }


def to_json(report: Report) -> str:
    return json.dumps(_masked(document(report)), indent=2, ensure_ascii=False) + "\n"


# HTML


# The 16 standard colours as a dark terminal shows them; rich's defaults are dull on a page.
THEME = TerminalTheme(
    (15, 18, 16),
    (214, 219, 212),
    [
        (12, 12, 12),
        (255, 107, 107),
        (95, 211, 95),
        (229, 192, 80),
        (97, 175, 239),
        (214, 112, 214),
        (86, 196, 210),
        (220, 220, 220),
    ],
    [
        (118, 118, 118),
        (255, 135, 135),
        (135, 255, 135),
        (255, 225, 110),
        (130, 190, 255),
        (240, 140, 240),
        (120, 230, 240),
        (255, 255, 255),
    ],
)


def _colour(color) -> str:
    if color.name in ("white", "bright_white"):
        return "#ffffff"
    return color.get_truecolor(THEME).hex


def css_for(style: str) -> str:
    """A rich style string as inline CSS, so labels keep their terminal colours."""
    if not style:
        return ""
    try:
        parsed = Style.parse(style)
    except Exception:  # an unknown style must not break the report
        return ""
    parts = []
    if parsed.color is not None:
        parts.append(f"color:{_colour(parsed.color)}")
    if parsed.bgcolor is not None:
        parts.append(f"background:{_colour(parsed.bgcolor)}")
    if parsed.bold:
        parts.append("font-weight:700")
    if parsed.italic:
        parts.append("font-style:italic")
    return ";".join(parts)


def _label(status: Status) -> str:
    return STATUS_STYLE[status][0]


def _badge(status: Status) -> str:
    return (
        f'<span class="badge" style="{css_for(STATUS_STYLE[status][1])}">'
        f"{html.escape(_label(status))}</span>"
    )


def _chips(found: dict[Status, int], skip_ok: bool = False) -> str:
    chips = []
    for status in ORDER:
        if skip_ok and status == Status.OK:
            continue
        number = found.get(status, 0)
        if number:
            chips.append(f'<span class="chip s-{status.value}">{number} {_label(status)}</span>')
    return "".join(chips) or '<span class="chip">nothing to report</span>'


def _e(value: str | None) -> str:
    return html.escape(mask_secrets(value or ""))


def _linked(escaped: str) -> str:
    """Escaped text with its web addresses made clickable."""
    return URL.sub(lambda m: f'<a href="{m[0]}" rel="noreferrer">{m[0]}</a>', escaped)


def _md_copy(columns: list[str], rows: list[list[str]], grouped: bool = False) -> str:
    """The table as Markdown in a hidden <pre>, and the button that copies it."""
    as_markdown = markdown.table(columns, rows, grouped=grouped)
    return (
        f'<pre class="md hidden">{_e(as_markdown)}</pre>'
        '<button type="button" class="copy md-copy" title="Copy this table as Markdown">'
        "Copy as Markdown</button>"
    )


def _table(table: Table) -> str:
    head = "".join(f"<th>{html.escape(c)}</th>" for c in table.columns)
    body = []
    previous = None
    for row in table.rows:
        cells = []
        for col, cell in enumerate(row):
            repeat = table.grouped and col == 0 and cell == previous
            cells.append(f"<td>{'' if repeat else _e(cell)}</td>")
        previous = row[0] if row else None
        body.append("<tr>" + "".join(cells) + "</tr>")
    caption = f'<p class="caption">{_e(table.caption)}</p>' if table.caption else ""
    copy = _md_copy(table.columns, table.rows, table.grouped)
    return (
        f'<div class="table"><div class="table-head"><h4>{html.escape(table.title)}</h4>'
        f"{copy}</div>"
        f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"
        f"{caption}</div>"
    )


def _rows(entry: est.Entry, fields: tuple[str, ...]) -> list[tuple[str, str]]:
    rows = []
    if "label" in fields and (entry.label or entry.target):
        rows.append(("Host", f'<span class="url">{_e(entry.label or entry.target)}</span>'))
    if "observed" in fields and entry.observed:
        rows.append(("Observed", f"<pre>{_e(chr(10).join(entry.observed))}</pre>"))
    if "why" in fields and entry.why:
        rows.append(("Why", f'<div class="why">{_e(entry.why)}</div>'))
    if "fix" in fields and entry.fix:
        rows.append(("Fix", f'<div class="why">{_linked(_e(entry.fix))}</div>'))
    if "reproduce" in fields and entry.reproduce:
        commands = "".join(
            f'<div class="cmd"><pre>{_e(cmd)}</pre>'
            '<button type="button" class="copy" title="Copy">Copy</button></div>'
            for cmd in entry.reproduce
        )
        rows.append(("Reproduce", commands))
    if "markdown" in fields and entry.markdown:
        rows.append(
            (
                "Markdown",
                f'<div class="cmd"><pre class="md">{_e(entry.markdown)}</pre>'
                '<button type="button" class="copy" title="Copy">Copy</button></div>',
            )
        )
    if "manual" in fields and entry.manual:
        steps = "".join(f"<li>{_e(step)}</li>" for step in entry.manual)
        rows.append(("Manual steps", f"<ol>{steps}</ol>"))
    if "references" in fields and entry.references:
        links = "".join(
            f'<li><a href="{_e(ref)}" rel="noreferrer">{_e(ref)}</a></li>'
            for ref in entry.references
        )
        rows.append(("References", f"<ul>{links}</ul>"))
    return rows


ALL_FIELDS = (
    "label",
    "observed",
    "why",
    "fix",
    "reproduce",
    "markdown",
    "manual",
    "references",
)
ABOVE = ("observed",)


def _dl(rows: list[tuple[str, str]]) -> str:
    if not rows:
        return ""
    return "<dl>" + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in rows) + "</dl>"


def _finding(instance: Instance, target_index: int) -> str:
    entry = instance.entry
    body = "".join(f"<dt>{n}</dt><dd>{v}</dd>" for n, v in _rows(entry, ALL_FIELDS))
    finding_id = f'<span class="fid">{html.escape(instance.finding_id)}</span>'
    search = _e(f"{instance.item.title} {entry.label} {instance.finding_id}".lower())
    return (
        f'<details class="finding" data-status="{entry.status.value}" '
        f'data-module="{html.escape(instance.item.prefix)}" data-target="{target_index}" '
        f'data-search="{search}">'
        f"<summary>{_badge(entry.status)}{finding_id}"
        f'<span class="title">{_e(instance.item.title)}</span></summary><dl>{body}</dl></details>'
    )


def _module(module: str, instances: list[Instance], table: Table | None, index: int) -> str:
    parts = [
        f'<section class="module" data-module="{html.escape(module)}" data-target="{index}">',
        f"<h3>{html.escape(module)}{_chips(counts(instances), skip_ok=True)}</h3>",
    ]
    if table:
        parts.append(_table(table))
    parts.extend(_finding(i, index) for i in _sort(instances))
    parts.append("</section>")
    return "".join(parts)


def _port_rows(host: Host) -> Table:
    rows = []
    for port in est.open_ports(host):
        service = port.service
        name = (service.name or "-") if service else "-"
        if service and service.tunnel == "ssl":
            name = f"ssl/{name}"
        version = " ".join(x for x in (service.product, service.version) if x) if service else ""
        rows.append(
            [f"{port.portid}/{port.protocol}", name, version or "-", web_label(port) or "-"]
        )
    return Table("Open ports", ["Port", "Service", "Version", "Page title and server"], rows)


def _target(results: Results, info: HostInfo, index: int, group: est.Shared | None) -> str:
    report = results.report
    title = _e(info.address + (f"  {', '.join(info.hostnames)}" if info.hostnames else ""))
    if info.skipped_reason:
        return (
            f'<section class="target" data-target="{index}"><h2>{title}</h2>'
            f'<p class="na">Skipped: {_e(info.skipped_reason)}</p></section>'
        )
    mine = results.for_host(info.address)
    facts = []
    if info.host and est.open_ports(info.host):
        tcp = [str(p.portid) for p in est.open_ports(info.host) if p.protocol == "tcp"]
        udp = [str(p.portid) for p in est.open_ports(info.host) if p.protocol == "udp"]
        facts.append(
            (
                "Open",
                "; ".join(
                    x
                    for x in (
                        f"TCP {', '.join(tcp)}" if tcp else "",
                        f"UDP {', '.join(udp)}" if udp else "",
                    )
                    if x
                ),
            )
        )
    else:
        facts.append(("Open", "no open ports"))
    if group:
        facts.append(("Group", f"Group {group.number}: {', '.join(group.addresses)}"))
    grid = "".join(f"<dt>{k}</dt><dd>{_e(v)}</dd>" for k, v in facts if v)
    ports = _table(_port_rows(info.host)) if info.host and est.open_ports(info.host) else ""
    for port in est.open_ports(info.host) if info.host else []:
        cert = port.script("ssl-cert")
        if cert:
            ports += (
                f'<p class="caption">Certificate on {port.portid}/{port.protocol}: '
                f"{_e(cert_summary(cert))}</p>"
            )
    by_prefix: dict[str, list[Instance]] = {}
    for instance in mine:
        by_prefix.setdefault(instance.item.prefix, []).append(instance)
    rows = [r for r in report.version_rows if r.target.split(":")[0] == info.address]
    table = version_table(rows)
    if table and "VER" not in by_prefix:
        by_prefix["VER"] = []
    modules = "".join(
        _module(p, by_prefix[p], table if p == "VER" else None, index) for p in sorted(by_prefix)
    )
    return (
        f'<section class="target" data-target="{index}">'
        f"<h2>{title}{_chips(counts(mine), skip_ok=True)}</h2>"
        f'<dl class="facts">{grid}</dl>{ports}{modules}</section>'
    )


# Several hosts: overview, each finding once, shared infrastructure


def _short(item: est.EstateFinding, address: str) -> str:
    """A grid cell as text: the short label, or "·" where the host does not have it."""
    status = item.status_for(address)
    if status is None or status == Status.OK:
        return "·"
    return SHORT.get(status, _label(status))


def _matrix(results: Results, estate: est.Estate, index_of: dict[str, int]) -> str:
    head = "".join(f"<th>{_e(h.address)}</th>" for h in estate.hosts)
    rows = []
    for item in estate.grid:
        cells = []
        for host in estate.hosts:
            status = item.status_for(host.address)
            if status is None or status == Status.OK:
                cells.append('<td class="dot">&middot;</td>')
            else:
                short = SHORT.get(status, _label(status))
                cells.append(f'<td><span class="cell s-{status.value}">{short}</span></td>')
        rows.append(
            f'<tr><td class="fid">{html.escape(item.finding_id)}</td>'
            f"<td>{_e(item.title)}</td>{''.join(cells)}</tr>"
        )
    if not rows:
        rows.append(
            f'<tr><td></td><td>nothing to report</td>{"<td></td>" * len(estate.hosts)}</tr>'
        )
    found = [counts(results.for_host(h.address)) for h in estate.hosts]
    totals = []
    for label, status in (
        ("Manual checks", Status.MANUAL_CHECK),
        ("Not assessed", Status.NOT_ASSESSED),
    ):
        values = "".join(f'<td class="dot">{c.get(status, 0)}</td>' for c in found)
        totals.append(f'<tr class="group"><td></td><td class="na">{label}</td>{values}</tr>')
    opened = "".join(f'<td class="dot">{len(est.open_ports(h))}</td>' for h in estate.hosts)
    totals.append(f'<tr><td></td><td class="na">Open ports</td>{opened}</tr>')
    quiet = estate.quiet
    notes = ""
    if quiet.no_ports:
        note = f" ({quiet.no_ports_note})" if quiet.no_ports_note else ""
        notes += f'<p class="na">No open ports: {_e(est.ip_ranges(quiet.no_ports) + note)}</p>'
    for addresses, reason in quiet.down:
        notes += f'<p class="na">Down or skipped: {_e(addresses)} ({_e(reason)})</p>'
    md_rows = [
        [item.finding_id, item.title, *(_short(item, h.address) for h in estate.hosts)]
        for item in estate.grid
    ]
    copy = _md_copy(["ID", "Finding", *(h.address for h in estate.hosts)], md_rows)
    return (
        f'<div class="table-head"><h2>Overview</h2>{copy}</div>'
        '<div class="table"><table class="matrix">'
        f"<thead><tr><th>ID</th><th>Finding</th>{head}</tr></thead>"
        f"<tbody>{''.join(rows)}{''.join(totals)}</tbody></table></div>{notes}"
    )


SHORT = {
    Status.CRITICAL: "CRIT",
    Status.HIGH: "HIGH",
    Status.MEDIUM: "MED",
    Status.LOW: "LOW",
    Status.INFO: "INFO",
    Status.OBSERVATION: "OBS",
    Status.MANUAL_CHECK: "MAN",
}


def _same(values: list) -> bool:
    return all(v == values[0] for v in values)


def _group(item: est.EstateFinding, total: int, index_of: dict[str, int]) -> str:
    entries = item.entries
    first = entries[0]
    same = [
        name
        for name in ("observed", "why", "fix", "markdown", "manual", "references")
        if _same([getattr(e, name) for e in entries])
    ]
    differ = [
        n for n in ("observed", "why", "fix", "reproduce", "markdown", "manual") if n not in same
    ]
    above = _dl(_rows(first, tuple(n for n in same if n in ABOVE)))
    below = _dl(_rows(first, tuple(n for n in same if n not in ABOVE)))
    blocks = []
    for entry in entries:
        badge = _badge(entry.status) if entry.status != item.status else ""
        rows = _dl(_rows(entry, tuple(differ)))
        blocks.append(
            f'<div class="instance"><h5>{_e(entry.label or entry.target)}{badge}</h5>{rows}</div>'
        )
    spread = f"{len(item.addresses)} of {total} hosts"
    if len(item.addresses) > 1 and item.same_result:
        spread += ", same result"
    targets = " ".join(str(index_of[a]) for a in item.addresses if a in index_of)
    search = " ".join([item.title, item.finding_id, *(e.label or e.target for e in entries)])
    return (
        f'<details class="finding group" data-status="{item.status.value}" '
        f'data-module="{html.escape(item.prefix)}" data-targets="{targets}" '
        f'data-search="{_e(search.lower())}">'
        f'<summary>{_badge(item.status)}<span class="fid">{html.escape(item.finding_id)}</span>'
        f'<span class="title">{_e(item.title)}</span>'
        f'<span class="spread">{spread}</span></summary>'
        f"{above}{''.join(blocks)}{below}</details>"
    )


def _shared(report: Report, estate: est.Estate) -> str:
    if not estate.shared:
        return ""
    parts = ["<h2>Shared infrastructure</h2>"]
    for group in estate.shared:
        facts = [("Hosts", ", ".join(group.addresses))]
        for reason, covered in group.reasons:
            name, _, detail = reason.partition(": ")
            if covered != group.addresses:
                detail += f" ({', '.join(covered)})"
            facts.append((name, detail))
        facts.append(("Likely", "one server, or a cluster behind several addresses"))
        grid = "".join(f"<dt>{k}</dt><dd>{_e(v)}</dd>" for k, v in facts)
        certs = "".join(
            f'<p class="caption">Certificate on {_e(label)}: {_e(cert_summary(script))}</p>'
            for label, script in group.certificates
        )
        names = sorted({n for a in group.addresses for n in report.hostnames.get(a, [])})
        title = f"Group {group.number}: {', '.join(group.addresses)}"
        if names:
            title += f" ({', '.join(names)})"
        parts.append(
            f'<section class="shared"><h4>{_e(title)}</h4>'
            f'<dl class="facts">{grid}</dl>{certs}</section>'
        )
    return "".join(parts)


def _by_finding(results: Results, estate: est.Estate, index_of: dict[str, int]) -> str:
    total = len(estate.hosts)
    listed = estate.listed + estate.not_assessed + estate.passed
    findings = "".join(_group(item, total, index_of) for item in listed)
    return (
        f"{_matrix(results, estate, index_of)}"
        f"<h2>Findings across {total} hosts</h2>{findings}"
        f"{_shared(results.report, estate)}"
    )


def _comparison(report: Report) -> str:
    comparison = report.comparison
    if comparison is None:
        return ""
    warnings = "".join(f"<li>{_e(w)}</li>" for w in comparison.warnings)
    ports = Table(
        "Ports",
        PORT_CHANGE_COLUMNS,
        port_change_rows(comparison),
        change_counts(comparison.ports, PORT_CHANGES),
    )
    findings = Table(
        "Findings",
        FINDING_CHANGE_COLUMNS,
        finding_change_rows(comparison),
        change_counts(comparison.findings, FINDING_CHANGES),
    )
    return (
        '<section class="shared"><h3>Compared with an earlier scan</h3>'
        f'<p class="meta">{_e(compared_with(comparison))}</p>'
        + (f"<h4>Warnings</h4><ul>{warnings}</ul>" if warnings else "")
        + _table(ports)
        + _table(findings)
        + "</section>"
    )


VIEWS = (
    '<span class="views"><button type="button" class="view on" data-view="finding">'
    'By finding</button><button type="button" class="view" data-view="target">'
    "By host</button></span>"
)


def to_html(report: Report) -> str:
    results = collect(report)
    infos = hosts(report)
    index_of = {info.address: i for i, info in enumerate(infos)}
    total = counts(results.instances)
    status_css = "".join(f".s-{s.value}{{{css_for(STATUS_STYLE[s][1])}}}" for s in ORDER)
    toggles = "".join(
        f'<label class="toggle"><input type="checkbox" value="{s.value}"'
        f'{"" if s == Status.OK else " checked"}>{_badge(s)}'
        f'<span class="n">{total.get(s, 0)}</span></label>'
        for s in ORDER
    )
    target_options = "".join(
        f'<option value="{i}">{_e(info.address)}</option>' for i, info in enumerate(infos)
    )
    module_names = sorted({i.item.prefix for i in results.instances})
    module_options = "".join(
        f'<option value="{html.escape(m)}">{html.escape(m)}</option>' for m in module_names
    )
    estate = est.build_estate(report)
    body = "".join(
        _target(results, info, i, estate.group_of(info.address)) for i, info in enumerate(infos)
    )
    run_wide = results.run_wide
    if run_wide:
        body += (
            '<section class="target run"><h2>The run</h2>'
            + "".join(_finding(i, -1) for i in _sort(run_wide))
            + "</section>"
        )
    views = ""
    if results.multi:
        views = VIEWS
        body = (
            f'<div id="view-finding">{_by_finding(results, estate, index_of)}</div>'
            f'<div id="view-target" class="hidden">{body}</div>'
        )
    body = _comparison(report) + body
    scanned = len(est.hosts_with_ports(report))
    return TEMPLATE.format(
        version=html.escape(__version__),
        generated=html.escape(datetime.now(UTC).strftime("%Y-%m-%d %H:%M")),
        mode=html.escape(report.mode or "external"),
        scanned=scanned,
        plural="" if scanned == 1 else "s",
        chips=_chips(total, skip_ok=True),
        status_css=status_css,
        toggles=toggles,
        target_options=target_options,
        module_options=module_options,
        body=body,
        views=views,
        script=SCRIPT,
        csp=CSP,
    )


# No external fonts, scripts or styles: the report opens offline and can be attached as is.
TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="PortGoblin {version}">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<title>PortGoblin report</title>
<style>
:root {{ color-scheme: dark; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: #0f1210; color: #d6dbd4;
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }}
header {{ padding: 20px 28px 12px; border-bottom: 1px solid #26302a; }}
h1 {{ margin: 0; font-size: 22px; color: #8fdc5a; letter-spacing: .3px; }}
.meta {{ color: #8a958c; margin-top: 4px; }}
.controls {{ position: sticky; top: 0; z-index: 2; background: #141915ee;
  backdrop-filter: blur(4px); padding: 10px 28px; border-bottom: 1px solid #26302a;
  display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; }}
.toggle {{ display: inline-flex; align-items: center; gap: 4px; cursor: pointer; }}
.toggle input {{ margin: 0; }}
.toggle .n {{ color: #8a958c; font-size: 12px; }}
select, input[type=search], button {{ background: #1b221d; color: #d6dbd4;
  border: 1px solid #344036; border-radius: 6px; padding: 4px 8px; font: inherit; }}
button {{ cursor: pointer; }}
button:hover {{ border-color: #5ab83a; }}
main {{ padding: 8px 28px 40px; }}
h2 {{ font-size: 18px; color: #b6f07a; margin: 26px 0 6px; word-break: break-all; }}
h3 {{ font-size: 15px; color: #8fdc5a; margin: 18px 0 6px; padding-top: 10px;
  border-top: 1px solid #222b24; }}
h4 {{ font-size: 13px; color: #b9c4bb; margin: 10px 0 4px; }}
.chip {{ display: inline-block; margin-left: 8px; padding: 1px 7px; border-radius: 10px;
  font-size: 12px; font-weight: 600; vertical-align: middle; }}
.badge {{ display: inline-block; min-width: 92px; text-align: center; padding: 1px 6px;
  border-radius: 4px; font-size: 11px; letter-spacing: .4px; margin-right: 8px; }}
{status_css}
dl.facts {{ display: grid; grid-template-columns: max-content 1fr; gap: 2px 16px; margin: 6px 0; }}
dl.facts dt {{ color: #8fdc5a; font-weight: 600; }}
dl.facts dd {{ margin: 0; }}
details.finding {{ background: #151b17; border: 1px solid #232c25; border-radius: 8px;
  margin: 6px 0; }}
details.finding[open] {{ border-color: #3a4a3d; }}
details.finding summary {{ cursor: pointer; padding: 7px 10px; list-style: none;
  display: flex; align-items: center; }}
details.finding summary::-webkit-details-marker {{ display: none; }}
.fid {{ color: #7d887f; font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px;
  margin-right: 10px; min-width: 64px; }}
.title {{ font-weight: 600; }}
details.finding dl {{ display: grid; grid-template-columns: 110px 1fr; gap: 6px 12px;
  margin: 0; padding: 4px 12px 12px; }}
details.finding dt {{ color: #8a958c; }}
details.finding dd {{ margin: 0; min-width: 0; }}
pre {{ margin: 0; white-space: pre-wrap; word-break: break-word;
  font: 12.5px/1.45 ui-monospace, Menlo, Consolas, monospace; }}
.why {{ white-space: pre-wrap; overflow-x: auto; }}
.why a {{ white-space: nowrap; }}
.url {{ word-break: break-all; }}
.cmd {{ display: flex; gap: 8px; align-items: flex-start; background: #0c100d;
  border: 1px solid #222b24; border-radius: 6px; padding: 6px 8px; margin-bottom: 4px; }}
.cmd pre {{ flex: 1; color: #5fd7d7; }}
.copy {{ font-size: 11px; padding: 2px 8px; }}
.table-head {{ display: flex; align-items: center; gap: 12px; }}
.md-copy {{ font-weight: 400; }}
pre.md {{ color: #d6dbd4; }}
ol, ul {{ margin: 0; padding-left: 20px; }}
a {{ color: #7fb6ff; }}
.na {{ color: #8a958c; }}
.table {{ margin: 8px 0 12px; overflow-x: auto; }}
table {{ border-collapse: collapse; font-size: 12.5px; }}
th {{ text-align: left; color: #8fdc5a; border-bottom: 1px solid #3a4a3d; padding: 4px 10px; }}
td {{ padding: 2px 10px; vertical-align: top; border-bottom: 1px solid #1b221d; }}
tr.group td {{ border-top: 1px solid #3a4a3d; }}
.caption {{ color: #8a958c; font-size: 12px; margin: 4px 0 0; }}
.hidden {{ display: none !important; }}
.views {{ display: inline-flex; }}
.view {{ border-radius: 0; }}
.view:first-child {{ border-radius: 6px 0 0 6px; }}
.view:last-child {{ border-radius: 0 6px 6px 0; border-left: 0; }}
.view.on {{ background: #2c4a2f; border-color: #5ab83a; }}
.spread {{ margin-left: auto; color: #8a958c; font-size: 12px; padding-left: 12px; }}
.instance {{ margin: 2px 12px 8px; padding: 4px 0 0 10px; border-left: 2px solid #2c4a2f; }}
.instance h5 {{ margin: 0 0 2px; font-size: 13px; color: #b6f07a; }}
.instance h5 .badge {{ margin-left: 10px; }}
.instance dl {{ padding: 2px 0 4px !important; }}
table.matrix td, table.matrix th {{ text-align: center; }}
table.matrix td:nth-child(2), table.matrix th:nth-child(2) {{ text-align: left; }}
.cell {{ display: inline-block; min-width: 44px; padding: 0 6px; border-radius: 4px;
  font-size: 11px; font-weight: 700; }}
td.dot {{ color: #5c675e; }}
section.shared {{ background: #121813; border: 1px solid #232c25; border-radius: 8px;
  padding: 4px 12px 8px; margin: 8px 0; }}
@media print {{
  .controls {{ display: none; }}
  body {{ background: #fff; color: #000; }}
  details.finding {{ break-inside: avoid; }}
}}
</style>
</head>
<body>
<header>
<h1>PortGoblin report</h1>
<div class="meta">PortGoblin {version} &middot; {generated} UTC &middot; {mode} &middot;
{scanned} host{plural} with open ports {chips}</div>
</header>
<div class="controls">
{toggles}
<select id="target"><option value="">All hosts</option>{target_options}</select>
<select id="module"><option value="">All modules</option>{module_options}</select>
<input id="search" type="search" placeholder="Search titles and hosts">
{views}
<button type="button" id="expand">Expand all</button>
<button type="button" id="collapse">Collapse all</button>
</div>
<main>
{body}
</main>
<script>{script}</script>
</body>
</html>
"""

# The report's only script, the same as ProbeGoblin's. Kept apart from TEMPLATE so its hash
# can go in the page's CSP.
SCRIPT = """
(() => {
  const $ = (s) => document.querySelector(s);
  const all = (s) => Array.from(document.querySelectorAll(s));
  const apply = () => {
    const shown = new Set(all('.toggle input:checked').map((i) => i.value));
    const target = $('#target').value;
    const inTarget = (d) => !target
      || (d.dataset.targets || d.dataset.target || '').split(' ').includes(target);
    const module = $('#module').value;
    const text = $('#search').value.trim().toLowerCase();
    all('details.finding').forEach((d) => {
      const ok = shown.has(d.dataset.status)
        && inTarget(d)
        && (!module || d.dataset.module === module)
        && (!text || d.dataset.search.includes(text));
      d.classList.toggle('hidden', !ok);
    });
    all('section.module').forEach((s) => {
      const ok = (!target || s.dataset.target === target)
        && (!module || s.dataset.module === module);
      s.classList.toggle('hidden', !ok);
    });
    all('section.target').forEach((s) => {
      s.classList.toggle('hidden', !!target && s.dataset.target !== target);
    });
  };
  all('button.view').forEach((b) => b.addEventListener('click', () => {
    all('button.view').forEach((o) => o.classList.toggle('on', o === b));
    $('#view-finding').classList.toggle('hidden', b.dataset.view !== 'finding');
    $('#view-target').classList.toggle('hidden', b.dataset.view !== 'target');
  }));
  all('.toggle input').forEach((i) => i.addEventListener('change', apply));
  ['#target', '#module'].forEach((s) => $(s).addEventListener('change', apply));
  $('#search').addEventListener('input', apply);
  const openAll = (open) => all('details.finding:not(.hidden)').forEach((d) => (d.open = open));
  $('#expand').addEventListener('click', () => openAll(true));
  $('#collapse').addEventListener('click', () => openAll(false));
  const copy = (text) => {
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
    const area = document.createElement('textarea');
    area.value = text; document.body.appendChild(area); area.select();
    document.execCommand('copy'); area.remove();
    return Promise.resolve();
  };
  all('button.copy').forEach((b) => b.addEventListener('click', () => {
    const label = b.dataset.label || (b.dataset.label = b.textContent);
    copy(b.previousElementSibling.textContent).then(() => {
      b.textContent = 'Copied'; setTimeout(() => (b.textContent = label), 1200);
    });
  }));
  apply();
})();
"""


def _csp() -> str:
    """Defence in depth: the report shows text taken from the hosts, so even if escaping
    ever slipped, nothing but the report's own script could run. Styles stay inline."""
    digest = base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode()
    return (
        f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; "
        "base-uri 'none'; form-action 'none'"
    )


CSP = _csp()
