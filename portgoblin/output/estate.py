"""The multi-host report: overview grid, findings across hosts, shared infrastructure and a
compact block per host. Used when two or more hosts have open ports; the terminal and the
--save file get the same layout.
"""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from portgoblin.analysis.estate import (
    Entry,
    Estate,
    EstateFinding,
    Shared,
    build_estate,
    combined,
    ip_ranges,
    open_ports,
)
from portgoblin.checks.tls import cert_fields
from portgoblin.core.models import ORDER, SEVERITIES, Host, Report, Script, Status
from portgoblin.output.links import hold_links, print_layout
from portgoblin.output.terminal import (
    COUNT_STYLE,
    STATUS_STYLE,
    _check_log,
    _comparison,
    _kv_table,
    _limited,
    _section,
    _services,
    _summary,
    _vulnerable_versions,
    banner,
    counts_text,
    host_count_label,
    plural,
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
# Over this many hosts the grid gives way to a Hosts count and the Results by host table.
MAX_GRID_HOSTS = 12
TITLE_WIDTH = 48
MIN_TITLE_WIDTH = 24
LABEL_WIDTH = 11


def badge(status: Status, short: bool = True) -> Text:
    label, style = STATUS_STYLE[status]
    return Text(f" {SHORT.get(status, label) if short else label} ", style=style)


def level_text(status: Status) -> Text:
    """A level written out, for lines outside the grid: "LOW", "MANUAL CHECK"."""
    return Text(STATUS_STYLE[status][0], style=COUNT_STYLE[status])


def _table(title: str | None = None) -> Table:
    return Table(
        title=title,
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
        show_edge=False,
    )


def _fields(console: Console, rows: list[tuple[str, Text | str]], indent: int) -> None:
    rows = [(name, value) for name, value in rows if value]
    if not rows:
        return
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(style="grey62", no_wrap=True, min_width=LABEL_WIDTH)
    table.add_column(overflow="fold")
    room = console.width - indent - LABEL_WIDTH - 4
    links: dict[str, str] = {}
    for name, value in rows:
        if isinstance(value, str):
            value = escape(hold_links(value, room, links))
        elif name == "References":
            value = Text(hold_links(value.plain, room, links), style=value.style)
        table.add_row(name, value)
    print_layout(console, Padding(table, (0, 0, 0, indent)), links)


def _commands(commands: list[str]) -> Text:
    return Text("\n".join(commands), style="cyan") if commands else Text("")


# Overview


def _grid_fits(estate: Estate, width: int, numbered: bool) -> bool:
    rows = estate.grid
    id_width = max((len(f.finding_id) for f in rows), default=6)
    title = (
        MIN_TITLE_WIDTH
        if numbered
        else min(max((len(f.title) for f in rows), default=10), TITLE_WIDTH)
    )
    column = 5 if numbered else max(len(h.address) for h in estate.hosts)
    return 2 + id_width + 2 + title + len(estate.hosts) * (column + 2) <= width


def _cell(item: EstateFinding, address: str) -> Text:
    status = item.status_for(address)
    if status is None or status not in SHORT:
        return Text("·", style="grey50")
    return badge(status)


def _overview(console: Console, estate: Estate) -> None:
    rows = estate.grid
    hosts = estate.hosts
    _section(
        console,
        "Overview",
        f"{plural(len(hosts), 'host')} with open ports, {plural(len(rows), 'finding')}",
    )
    width = console.width
    if len(hosts) > MAX_GRID_HOSTS or not (
        _grid_fits(estate, width, False) or _grid_fits(estate, width, True)
    ):
        _overview_counts(console, estate)
        _quiet(console, estate)
        _results_by_host(console, estate)
        return
    numbered = not _grid_fits(estate, width, False)
    if numbered:
        key = Text("  ")
        for number, host in enumerate(hosts, start=1):
            key.append(f"{number} = ", style="grey62")
            key.append(f"{host.address}   ")
        console.print(key)
    table = _table()
    table.add_column("ID", no_wrap=True)
    table.add_column("Finding", overflow="fold", max_width=TITLE_WIDTH)
    for number, host in enumerate(hosts, start=1):
        table.add_column(str(number) if numbered else host.address, justify="center", no_wrap=True)
    for item in rows:
        table.add_row(
            item.finding_id,
            escape(item.title),
            *(_cell(item, h.address) for h in hosts),
        )
    if not rows:
        table.add_row("", Text("No findings", style="green"), *("" for _ in hosts))
    table.add_section()
    manual = [f for f in estate.listed if _has_manual(f)]
    table.add_row(
        "",
        Text("Manual checks", style="grey62"),
        *(_count(_manual_count(manual, h.address)) for h in hosts),
    )
    table.add_row(
        "",
        Text("Not assessed", style="grey62"),
        *(_count(sum(1 for f in estate.not_assessed if f.status_for(h.address))) for h in hosts),
    )
    table.add_row(
        "",
        Text("Open TCP/UDP", style="grey62"),
        *(Text(_open_count(h)) for h in hosts),
    )
    console.print(Padding(table, (1, 0, 1, 1)))
    _quiet(console, estate)


def _manual_count(manual: list[EstateFinding], address: str) -> int:
    return sum(1 for f in manual if f.status_for(address) is Status.MANUAL_CHECK)


def _has_manual(item: EstateFinding) -> bool:
    return any(e.status is Status.MANUAL_CHECK for e in item.entries)


def _count(number: int) -> Text:
    return Text(str(number), style="grey50" if not number else "bold")


def _open_count(host: Host) -> str:
    ports = open_ports(host)
    tcp = sum(1 for p in ports if p.protocol == "tcp")
    return f"{tcp}/{len(ports) - tcp}"


def _overview_counts(console: Console, estate: Estate) -> None:
    """Too many hosts for a column each: how many hosts have each finding, and the worst."""
    table = _table()
    table.add_column("ID", no_wrap=True)
    table.add_column("Finding", overflow="fold")
    table.add_column("Hosts", justify="right", no_wrap=True)
    table.add_column("Worst", no_wrap=True)
    for item in estate.grid:
        table.add_row(
            item.finding_id, escape(item.title), str(len(item.addresses)), badge(item.status)
        )
    if not estate.grid:
        table.add_row("", Text("No findings", style="green"), "", "")
    console.print(Padding(table, (1, 0, 1, 1)))


def _quiet(console: Console, estate: Estate) -> None:
    quiet = estate.quiet
    table = _kv_table()
    table.columns[1].overflow = "fold"
    if quiet.no_ports:
        note = f" ({quiet.no_ports_note})" if quiet.no_ports_note else ""
        table.add_row("  No open ports", ip_ranges(quiet.no_ports) + note)
    else:
        table.add_row("  No open ports", "none")
    if quiet.down:
        table.add_row("  Down or skipped", "\n".join(f"{a} ({r})" for a, r in quiet.down))
    else:
        table.add_row("  Down or skipped", "none")
    console.print(table)
    console.print()


def _results_by_host(console: Console, estate: Estate) -> None:
    statuses = [status for status in ORDER if status is not Status.OK]
    table = _table("Results by host")
    table.add_column("Host", no_wrap=True)
    for status in statuses:
        table.add_column(
            STATUS_STYLE[status][0].title(), justify="right", header_style=COUNT_STYLE[status]
        )
    for host in estate.hosts:
        counts: dict[Status, int] = {}
        for item in estate.findings:
            level = item.status_for(host.address)
            if level is not None:
                counts[level] = counts.get(level, 0) + 1
        table.add_row(
            host.address,
            *(
                Text(str(counts.get(s, 0)), style=COUNT_STYLE[s] if counts.get(s) else "grey50")
                for s in statuses
            ),
        )
    console.print(Padding(table, (0, 0, 1, 1)))


# Findings across hosts


def _same(values: list) -> bool:
    return len({repr(v) for v in values}) <= 1


def _templated(cluster: list[Entry]) -> list[str] | None:
    """Reproduce commands after the first, with the host replaced by <host>, if they are the
    same for every host in the cluster."""
    forms = [tuple(c.replace(e.address, "<host>") for c in e.reproduce[1:]) for e in cluster]
    if _same(forms) and forms and forms[0]:
        return list(forms[0])
    return None


def _host_rows(console: Console, cluster: list[Entry], indent: int, worst_status: Status) -> None:
    """One line per host: host:port, its level when lower, its reproduce command(s)."""
    template = _templated(cluster)
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    show_level = any(e.status is not worst_status for e in cluster)
    if show_level:
        table.add_column(no_wrap=True)
    table.add_column(overflow="fold")
    for entry in cluster:
        commands = entry.reproduce[:1] if template else entry.reproduce
        cells: list[Text | str] = [escape(entry.label or entry.address)]
        if show_level:
            cells.append(level_text(entry.status) if entry.status is not worst_status else "")
        cells.append(_commands(commands))
        table.add_row(*cells)
    console.print(Padding(table, (0, 0, 0, indent)))
    if template:
        _fields(console, [("Reproduce", _commands(template))], indent)


def _entry_fields(
    entry: Entry, verbose: bool, why: bool = True, fix: bool = True, manual: bool = True
) -> list[tuple[str, Text | str]]:
    rows: list[tuple[str, Text | str]] = [
        ("Observed", "\n".join(_limited(entry.observed, verbose)))
    ]
    if why:
        rows.append(("Why", entry.why))
    if fix:
        rows.append(("Fix", entry.fix or ""))
    rows.append(("Reproduce", _commands(entry.reproduce)))
    if manual:
        rows.append(("Manual", "\n".join(entry.manual)))
    return rows


def _references(entries: list[Entry], verbose: bool) -> list[tuple[str, Text | str]]:
    if not verbose:
        return []
    refs = list(dict.fromkeys(r for e in entries for r in e.references))
    return [("References", Text("\n".join(refs), style="grey62"))] if refs else []


def _finding(console: Console, item: EstateFinding, total: int, verbose: bool) -> None:
    worst_status = item.status
    label, style = STATUS_STYLE[worst_status]
    count = len(item.addresses)
    head = Text("  ")
    head.append(f" {label} ", style=style)
    head.append(f"  {item.finding_id}", style="bold")
    head.append(f"  {item.title}", style="bold")
    tail = f"   {count} of {plural(total, 'host')}"
    if count > 1 and item.same_result:
        tail += ", same result"
    head.append(tail)
    console.print(head)

    entries = item.entries
    clusters = item.clusters()
    why_same = _same([e.why for e in entries])
    fix_same = _same([e.fix for e in entries])
    manual_same = _same([e.manual for e in entries])
    first = entries[0]
    all_why, all_fix = combined(entries)
    if len(entries) == 1:
        console.print(Text(f"    {first.label or first.address}", style="bold"))
        _fields(console, _entry_fields(first, verbose) + _references(entries, verbose), 6)
        console.print()
        return
    if len(clusters) == 1:
        _fields(console, [("Observed", "\n".join(_limited(first.observed, verbose)))], 4)
        _host_rows(console, entries, 4, worst_status)
    else:
        for cluster in clusters:
            lead = cluster[0]
            level = lead.status
            if len(cluster) == 1:
                line = Text(f"    {lead.label or lead.address}", style="bold")
                if level is not worst_status:
                    line.append("  ")
                    line.append_text(level_text(level))
                console.print(line)
                _fields(
                    console,
                    _entry_fields(
                        lead, verbose, why=not why_same, fix=not fix_same, manual=not manual_same
                    ),
                    6,
                )
                continue
            line = Text(f"    {host_count_label([e.target for e in cluster])}", style="bold")
            if level is not worst_status:
                line.append(" at ")
                line.append_text(level_text(level))
            line.append(", same result")
            console.print(line)
            rows: list[tuple[str, Text | str]] = [
                ("Observed", "\n".join(_limited(lead.observed, verbose)))
            ]
            why, fix = combined(cluster)
            if not why_same:
                rows.append(("Why", why))
            if not fix_same:
                rows.append(("Fix", fix or ""))
            if not manual_same:
                rows.append(("Manual", "\n".join(lead.manual)))
            _fields(console, rows, 6)
            _host_rows(console, cluster, 6, level)
    shared: list[tuple[str, Text | str]] = []
    if why_same or len(clusters) == 1:
        shared.append(("Why", all_why))
    if fix_same or len(clusters) == 1:
        shared.append(("Fix", all_fix or ""))
    if manual_same or len(clusters) == 1:
        manual = dict.fromkeys(step for entry in entries for step in entry.manual)
        shared.append(("Manual", "\n".join(manual)))
    _fields(console, shared + _references(entries, verbose), 4)
    console.print()


def _findings(console: Console, estate: Estate, verbose: bool) -> None:
    listed = estate.listed
    counts = counts_text(estate.counts(), only=(*SEVERITIES, Status.MANUAL_CHECK))
    if any(f.status is Status.OBSERVATION for f in listed):
        observations = sum(1 for f in listed if f.status is Status.OBSERVATION)
        if counts.plain:
            counts.append(" | ", style="grey50")
        counts.append(plural(observations, "observation"), style=COUNT_STYLE[Status.OBSERVATION])
    total = len(estate.hosts)
    _section(
        console,
        f"Findings across {plural(total, 'host')}",
        counts if counts.plain else Text("nothing to report", "green"),
    )
    console.print()
    for item in listed:
        _finding(console, item, total, verbose)


# Shared infrastructure and hosts


NAME_KEYS = {
    "commonName": "CN",
    "organizationName": "O",
    "organizationalUnitName": "OU",
    "countryName": "C",
    "localityName": "L",
    "stateOrProvinceName": "ST",
}


def _name(value: str) -> str:
    parts = []
    for part in value.split("/"):
        key, _, text = part.partition("=")
        if text:
            parts.append(f"{NAME_KEYS.get(key, key)} {text}")
    return ", ".join(parts) or value


def cert_summary(script: Script) -> str:
    fields = cert_fields(script)
    bits = [_name(fields.get("Subject", "?"))]
    san = fields.get("Subject Alternative Name") or next(
        (
            line.split(":", 1)[1].strip()
            for line in script.output.splitlines()
            if line.startswith("Subject Alternative Name:")
        ),
        "",
    )
    if san:
        bits.append("SAN " + san.replace("DNS:", ""))
    issuer = fields.get("Issuer")
    if issuer:
        bits.append("self-signed" if issuer == fields.get("Subject") else "issuer " + _name(issuer))
    expiry = fields.get("Not valid after")
    if expiry:
        bits.append("valid to " + expiry.split("T")[0])
    return " | ".join(bits)


def _port_table(host_ports: list, verbose: bool, indent: int) -> Padding:
    table = Table(
        box=box.SIMPLE_HEAD,
        header_style="bold green3",
        border_style="grey42",
        show_edge=False,
        padding=(0, 2, 0, 0),
    )
    table.add_column("Port", no_wrap=True)
    table.add_column("Service")
    table.add_column("Version", overflow="fold")
    if verbose:
        table.add_column("CPE", overflow="fold")
    for port in host_ports:
        service = port.service
        name = service.name if service and service.name else "unknown"
        if service and service.tunnel == "ssl":
            name = f"ssl/{name}"
        version = (
            " ".join(x for x in (service.product, service.version, service.extrainfo) if x)
            if service
            else ""
        )
        cells = [f"{port.portid}/{port.protocol}", escape(name), escape(version) or "-"]
        if verbose:
            cells.append(escape("\n".join(service.cpes)) if service and service.cpes else "-")
        table.add_row(*cells)
    return Padding(table, (0, 0, 0, indent))


def _group_findings(estate: Estate, group: Shared) -> str:
    parts = []
    for item in estate.listed:
        members = [a for a in group.addresses if item.status_for(a)]
        if not members:
            continue
        statuses = {s for a in members if (s := item.status_for(a))}
        level = SHORT.get(min(statuses, key=ORDER.index), "")
        if len(members) == len(group.addresses):
            same = _same([[e.result() for e in item.entries if e.address == a] for a in members])
            where = "all, same result" if same else "all"
        else:
            where = ", ".join(members)
        parts.append(f"{item.finding_id} {level} ({where})")
    return "\n".join(parts) or "none"


def _shared(console: Console, report: Report, estate: Estate, verbose: bool) -> None:
    if not estate.shared:
        return
    _section(console, "Shared infrastructure", plural(len(estate.shared), "group"))
    console.print()
    for group in estate.shared:
        table = _kv_table()
        table.columns[1].overflow = "fold"
        for reason, covered in group.reasons:
            name, _, detail = reason.partition(": ")
            if covered != group.addresses:
                detail += f" ({', '.join(covered)})"
            table.add_row(name, escape(detail))
        table.add_row("Likely", "one server, or a cluster behind several addresses")
        table.add_row("Findings", escape(_group_findings(estate, group)))
        names = sorted({n for a in group.addresses for n in report.hostnames.get(a, [])})
        title = f"Group {group.number}: {', '.join(group.addresses)}"
        if names:
            title += f" ({', '.join(names)})"
        console.print(
            Panel(
                table,
                title=f"[bold]{escape(title)}[/]",
                title_align="left",
                box=box.ROUNDED,
                border_style="green4",
            )
        )
        lead = next(h for h in estate.hosts if h.address == group.addresses[0])
        if group.same_services:
            console.print(_port_table(open_ports(lead), verbose, 2))
        if group.certificates:
            certs = _kv_table()
            certs.columns[0].style = "grey62"
            certs.columns[1].overflow = "fold"
            for port_label, script in group.certificates:
                certs.add_row(f"  Certificate on {port_label}", escape(cert_summary(script)))
            console.print(certs)
        console.print()


def _open_summary(host: Host) -> str:
    parts = []
    for protocol in ("tcp", "udp"):
        ports = host.ports_in_state(protocol, "open")
        if ports:
            parts.append(f"{protocol.upper()} " + ", ".join(str(p.portid) for p in ports))
    filtered = len(host.ports_in_state("udp", "open|filtered"))
    if filtered:
        parts.append(f"{filtered} UDP open|filtered")
    return " | ".join(parts) or "none"


def _not_assessed_lines(estate: Estate, address: str) -> str:
    lines = []
    for item in estate.not_assessed:
        for entry in item.entries:
            if entry.address != address:
                continue
            reason = "; ".join(entry.observed).removeprefix("Not assessed: ")
            where = f" on {entry.label.split(':', 1)[1]}" if ":" in entry.label else ""
            line = f"{item.finding_id} {item.title}{where}: {reason}"
            if line not in lines:
                lines.append(line)
    return "\n".join(lines) or "nothing"


def _hosts(console: Console, report: Report, estate: Estate, verbose: bool) -> None:
    _section(console, "Hosts", f"{len(estate.hosts)} with open ports")
    console.print()
    for host in estate.hosts:
        group = estate.group_of(host.address)
        head = Text(host.address, style="bold green3")
        names = report.hostnames.get(host.address) or host.hostnames
        if names:
            head.append("  " + ", ".join(names))
        if group:
            head.append(f"   Group {group.number}", style="grey62")
        console.print(head)
        table = _kv_table()
        table.columns[0].style = "grey62"
        table.columns[1].overflow = "fold"
        table.add_row("  Open", _open_summary(host))
        if group and group.same_services:
            table.add_row("  Services", f"see Group {group.number}")
        found = estate.host_findings(host.address)
        table.add_row(
            "  Findings",
            ", ".join(f"{f.finding_id} {SHORT.get(s, '')}" for f, s in found) or "none",
        )
        table.add_row("  Not assessed", escape(_not_assessed_lines(estate, host.address)))
        console.print(table)
        if not (group and group.same_services):
            console.print(_port_table(open_ports(host), verbose, 4))
        shown = {label for label, _ in group.certificates} if group else set()
        certs = _kv_table()
        certs.columns[0].style = "grey62"
        certs.columns[1].overflow = "fold"
        for port in open_ports(host):
            script = port.script("ssl-cert")
            label = f"{port.portid}/{port.protocol}"
            if script and script.output.strip() and label not in shown:
                certs.add_row(f"    Certificate on {label}", escape(cert_summary(script)))
        if certs.row_count:
            console.print(certs)
        console.print()


def _passed(console: Console, estate: Estate) -> None:
    if not estate.passed:
        return
    _section(console, "Passed checks")
    table = _kv_table()
    total = len(estate.hosts)
    for item in estate.passed:
        table.add_row(
            f"{escape(item.finding_id)} {escape(item.title)}",
            f"{len(item.addresses)} of {plural(total, 'host')}",
        )
    console.print(table)
    console.print()


def _not_assessed(console: Console, report: Report, estate: Estate, verbose: bool) -> None:
    errors = report.scan.parse_errors
    if not estate.not_assessed and not errors:
        return
    _section(console, "Not assessed")
    table = _kv_table()
    table.columns[1].overflow = "fold"
    for item in estate.not_assessed:
        reasons: dict[str, list[str]] = {}
        for entry in item.entries:
            reason = "; ".join(entry.observed) or "Not assessed"
            reasons.setdefault(reason, []).append(entry.label or entry.address)
        lines = [
            f"{reason} ({', '.join(where)})" if where != [""] else reason
            for reason, where in reasons.items()
        ]
        table.add_row(
            f"{escape(item.finding_id)} {escape(item.title)}",
            escape("\n".join(_limited(lines, verbose))),
        )
    for error in errors:
        table.add_row("nmap output", escape(f"Not assessed: {error}"))
    console.print(table)
    console.print()


def render_estate(console: Console, report: Report, verbose: bool = False) -> None:
    estate = build_estate(report)
    banner(console)
    quiet = len(estate.quiet.no_ports)
    live = f"{plural(len(estate.hosts), 'host')} with open ports"
    if quiet:
        live += f", {quiet} with none"
    _summary(console, report, estate.counts(), live)
    _comparison(console, report)
    _overview(console, estate)
    if report.checks_run or report.intel_run or estate.listed:
        _findings(console, estate, verbose)
    _vulnerable_versions(console, report, verbose)
    _shared(console, report, estate, verbose)
    _hosts(console, report, estate, verbose)
    _services(console, report)
    _passed(console, estate)
    _not_assessed(console, report, estate, verbose)
    if verbose:
        _check_log(console, report)
