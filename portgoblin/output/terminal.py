"""Terminal output with rich: pre-flight, live progress, the report, runs and doctor."""

from __future__ import annotations

import io
import ipaddress
import os
import time
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TaskID, TextColumn, TimeElapsedColumn
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from portgoblin import TAGLINE, __version__
from portgoblin.analysis.compare import FINDING_CHANGES, PORT_CHANGES, counts
from portgoblin.analysis.estate import is_multi_host
from portgoblin.analysis.quick_wins import Sections, host_counts, sections
from portgoblin.analysis.services import group_services, open_filtered_udp
from portgoblin.analysis.versions import LABEL
from portgoblin.core import nmap_runner as nr
from portgoblin.core.engine import RunState, state_summary
from portgoblin.core.models import (
    ORDER,
    SEVERITIES,
    Comparison,
    Finding,
    Host,
    Report,
    Status,
    VersionRow,
)
from portgoblin.core.nmap_runner import EXTRA_UDP
from portgoblin.core.preflight import PreflightPlan, ToolStatus, format_duration, timing_label
from portgoblin.output import art
from portgoblin.output.links import hold_links, print_layout

PORT_LIST_LIMIT = 12
FINDING_MARGIN = 22  # a finding's label column and the padding of both columns


def make_console(no_color: bool = False) -> Console:
    if no_color:
        return Console(color_system=None, highlight=False)
    return Console(highlight=False)


def plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def host_count_label(entries: list[str]) -> str:
    """'14 hosts', or '1 host, 2 services' when one host has several affected ports."""
    addresses = {entry.split(":", 1)[0] for entry in entries}
    label = plural(len(addresses), "host")
    if len(entries) != len(addresses):
        label += f", {plural(len(entries), 'service')}"
    return label


def banner(console: Console) -> None:
    tag = Text()
    tag.append(f"PortGoblin {__version__}", style="bold green3")
    tag.append(" | ", style="grey50")
    tag.append(TAGLINE, style="italic grey70")
    console.print(tag)
    console.print()


GOBLIN_STYLE = "chartreuse2"
DOOR_STYLE = "orange1"
# The title's top-to-bottom gradient, the same shades as ProbeGoblin's title.
TITLE_SHADES = [
    "#b6f07a",
    "#9be564",
    "#86d856",
    "#6fc947",
    "#5ab83a",
    "#47a52f",
    "#389326",
    "#2c821e",
]
TITLE_GAP = 2


def _mascot_text(row: int) -> Text:
    line = art.MASCOT[row] if row < len(art.MASCOT) else ""
    text = Text()
    for col, char in enumerate(line.ljust(art.ART_WIDTH)):
        if char == " ":
            text.append(char)
        else:
            text.append(char, DOOR_STYLE if art.is_door(row, col) else GOBLIN_STYLE)
    return text


def art_lines(width: int) -> list[Text]:
    """The mascot (the goblin at the door), with the title beside it if it fits.

    Wide terminals get the title on one line, narrower ones get Port over Goblin, and below
    the width of the art itself there is no art at all.
    """
    if width < art.ART_WIDTH:
        return []
    title: list[str] = []
    for candidate in (art.TITLE_WIDE, art.TITLE_PORT + [""] + art.TITLE_GOBLIN):
        if art.ART_WIDTH + TITLE_GAP + max(len(line) for line in candidate) <= width:
            title = candidate
            break
    rows = len(art.MASCOT)
    start = (rows - len(title)) // 2
    lines = []
    for row in range(rows):
        text = _mascot_text(row)
        index = row - start
        if title and 0 <= index < len(title):
            # Each word starts the gradient again, so "Goblin" under "Port" matches it.
            block = title[:index][::-1]
            depth = block.index("") if "" in block else index
            shade = TITLE_SHADES[depth % len(TITLE_SHADES)]
            text.append(" " * TITLE_GAP + title[index], f"bold {shade}")
        text.rstrip()
        lines.append(text)
    return lines


def art_banner(console: Console) -> None:
    """The art on an interactive colour terminal, otherwise the plain banner line.

    Saved reports and --no-color output always get the plain line.
    """
    if console.is_terminal and console.color_system and not console.no_color:
        lines = art_lines(console.width)
        if lines:
            for line in lines:
                console.print(line, no_wrap=True, crop=True)
            console.print()
    banner(console)


def _kv_table() -> Table:
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(style="bold green3", no_wrap=True)
    table.add_column()
    return table


def render_preflight(
    console: Console,
    plan: PreflightPlan,
    checks: str,
    save_path: str | None,
    intel: str | None = None,
) -> None:
    ts = plan.target_set
    table = _kv_table()
    for target in ts.targets:
        if target.hostname:
            table.add_row("Target", f"{escape(target.spec)} resolves to {', '.join(target.ips)}")
        else:
            table.add_row("Target", escape(target.spec))
    if ts.exclusions:
        table.add_row("Excluded", escape(", ".join(t.spec for t in ts.exclusions)))
    excluded = f", {ts.excluded_count} excluded" if ts.excluded_count else ""
    table.add_row("Hosts", f"{ts.host_count} after exclusions{excluded}")
    mode = plan.options.mode.value
    table.add_row(
        "Mode",
        (
            "External (the default; --internal for internal networks)"
            if mode == "external"
            else "Internal"
        ),
    )
    table.add_row("Timing", timing_label(plan.options))
    if plan.source:
        source = plan.source
        if mode == "external" and not ipaddress.IPv4Address(source).is_global:
            source += " (behind NAT: the client sees this machine's public address)"
        table.add_row("Source address", source)
    phases = []
    if plan.options.mode.value == "internal":
        phases.append("1 host discovery")
    else:
        phases.append("no host discovery (-Pn, external)")
    if plan.options.tcp:
        phases += ["2 all TCP ports", "3 TCP service detection"]
    if plan.options.udp:
        when = "parallel with TCP" if plan.options.udp_parallel and plan.options.tcp else ""
        extra = " and ".join([", ".join(str(p) for p in EXTRA_UDP[:-1]), str(EXTRA_UDP[-1])])
        phases.append(
            f"4 UDP top {plan.options.top_udp} ports plus {extra}" + (f" ({when})" if when else "")
        )
    table.add_row("Phases", ", ".join(phases))
    table.add_row("Follow-up checks", checks)
    if intel:
        table.add_row("Version intelligence", intel)
    if save_path:
        table.add_row("Save to", escape(save_path))
    missing = plan.missing_tools
    table.add_row(
        "Missing tools",
        ", ".join(f"{t.name} ({t.install})" for t in missing) if missing else "None",
    )
    est = plan.estimate
    parts = []
    if plan.options.tcp:
        parts.append(f"TCP up to {format_duration(est.tcp_seconds)}")
    if plan.options.udp:
        extra = " extra" if plan.options.udp_parallel and plan.options.tcp else ""
        parts.append(f"UDP roughly {format_duration(est.udp_seconds)}{extra}")
    table.add_row(
        "Estimate",
        f"{format_duration(est.total_seconds)} worst case ({'; '.join(parts)}). "
        "Service detection not included.",
    )
    console.print(
        Panel(
            table,
            title="[bold]Pre-flight[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="green4",
        )
    )
    for warning in plan.warnings:
        console.print(f"[yellow]Check scope:[/yellow] {escape(warning)}")
    if plan.warnings:
        console.print()


def render_import_preflight(console: Console, plan, tools: list[ToolStatus], root: bool) -> None:
    """What the follow-up checks for an import will contact, before any traffic."""
    hosts = [host.address for host, _ in plan]
    names: list[str] = []
    for _, matched in plan:
        for check, _ports in matched:
            if check.name not in names:
                names.append(check.name)
    udp = any(check.protocol == "udp" for _, matched in plan for check, _ in matched)
    table = _kv_table()
    table.columns[1].overflow = "fold"
    shown = ", ".join(hosts[:20]) + (f" (+{len(hosts) - 20} more)" if len(hosts) > 20 else "")
    table.add_row("Hosts", f"{plural(len(hosts), 'host')}: {shown}")
    table.add_row("Checks", ", ".join(names))
    table.add_row(
        "Traffic",
        "TCP connect to up to 5 hosts, then read-only checks, one attempt per service, "
        "one host at a time",
    )
    if udp and not root:
        table.add_row("UDP checks", "Not run: they need root (sudo)")
    missing = [t for t in tools if not t.found and t.name in ("netexec", "smbclient")]
    if missing:
        table.add_row("Missing tools", ", ".join(f"{t.name} ({t.install})" for t in missing))
    console.print(
        Panel(
            table,
            title="[bold]Follow-up checks for imported hosts[/]",
            title_align="left",
            box=box.ROUNDED,
            border_style="green4",
        )
    )


class RichReporter:
    """Live progress per phase from nmap's --stats-every output."""

    def __init__(self, console: Console) -> None:
        self.console = console
        self.progress = Progress(
            TextColumn("{task.description}"),
            BarColumn(),
            TextColumn("{task.percentage:>5.1f}%"),
            TextColumn("{task.fields[remaining]}"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        )
        self.tasks: dict[str, TaskID] = {}
        self.labels: dict[str, str] = {}
        self.started: dict[str, float] = {}

    def __enter__(self) -> RichReporter:
        self.progress.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.progress.stop()

    def chunk_start(self, index: int, total: int, host_count: int) -> None:
        if total > 1:
            self.console.print(f"Chunk {index + 1}/{total}: {host_count} hosts")

    def phase_start(self, key: str, label: str) -> None:
        self.labels[key] = label
        self.started[key] = time.monotonic()
        self.tasks[key] = self.progress.add_task(escape(label), total=100, remaining="")

    def phase_progress(self, key: str, progress: nr.Progress) -> None:
        task = self.tasks.get(key)
        if task is not None:
            remaining = f"{progress.remaining} left" if progress.remaining else ""
            self.progress.update(task, completed=progress.percent, remaining=remaining)

    def phase_end(self, key: str) -> None:
        task = self.tasks.pop(key, None)
        if task is not None:
            self.progress.remove_task(task)
            elapsed = time.monotonic() - self.started.pop(key, time.monotonic())
            took = f" ({format_duration(elapsed)})"
            self.console.print(f"  {escape(self.labels.get(key, key))} finished{took}")

    def message(self, text: str) -> None:
        self.console.print(escape(text))

    def set_label(self, key: str, label: str) -> None:
        task = self.tasks.get(key)
        if task is not None:
            self.progress.update(task, description=escape(label))


def _port_list(ports: list[int]) -> str:
    if not ports:
        return "-"
    shown = ", ".join(str(p) for p in ports[:PORT_LIST_LIMIT])
    if len(ports) > PORT_LIST_LIMIT:
        shown += f" (+{len(ports) - PORT_LIST_LIMIT} more)"
    return shown


def _summary(
    console: Console,
    report: Report,
    counts: dict[Status, int],
    live_label: str | None = None,
) -> None:
    scan = report.scan
    table = _kv_table()
    if report.source == "scan":
        table.add_row("Mode", f"{(report.mode or '').capitalize()} | {report.timing or ''}")
        excluded = f", {report.excluded_count} excluded" if report.excluded_count else ""
        hosts = plural(report.host_count or 0, "host")
        table.add_row("Targets", f"{escape(', '.join(report.targets))} ({hosts}{excluded})")
    else:
        table.add_row("Imported", escape(", ".join(report.imported_files)))
        if scan.nmap_versions:
            table.add_row("nmap", ", ".join(scan.nmap_versions))
    live = len(scan.live_hosts())
    live_parts = [live_label or plural(live, "host")]
    if report.tcp_scanned:
        live_parts.append(f"{scan.count_ports('tcp', 'open')} TCP open")
    if report.udp_scanned:
        live_parts.append(f"{scan.count_ports('udp', 'open')} UDP open")
        live_parts.append(f"{scan.count_ports('udp', 'open|filtered')} UDP open|filtered")
    table.add_row("Live", " | ".join(live_parts))
    if report.duration_seconds is not None:
        table.add_row("Duration", format_duration(report.duration_seconds))
    if report.checks_run or report.intel_run:
        shown = [status for status in ORDER if status is not Status.OK]
        table.add_row("Results", counts_text(counts, include_zero=True, only=tuple(shown)))
    if report.max_rate:
        table.add_row("Max rate", f"{report.max_rate} packets per second (--max-rate)")
    if report.interrupted:
        table.add_row("Status", "[yellow]Interrupted: results so far[/yellow]")
    console.print(Panel(table, box=box.ROUNDED, border_style="green4"))
    console.print()


CHANGE_STYLE = {
    "new": "bold red3",
    "closed": "bold green3",
    "fixed": "bold green3",
    "changed": "bold dark_orange",
    "still present": "bold yellow3",
    "not checked": "grey50",
}


def change_counts(changes: list, order: tuple[str, ...]) -> str:
    """For example "1 new | 2 fixed | 5 still present | 0 not checked"."""
    found = counts(changes)
    return " | ".join(f"{found.get(change, 0)} {change}" for change in order)


def _change_table(columns: list[str]) -> Table:
    table = Table(box=box.SIMPLE_HEAD, header_style="bold green3", border_style="grey42")
    for column in columns:
        table.add_column(column, overflow="fold")
    return table


def port_change_rows(comparison: Comparison) -> list[list[str]]:
    rows = []
    for item in comparison.ports:
        service = item.after or item.before or "-"
        if item.before and item.after:
            service = f"{item.before} to {item.after}"
        rows.append([item.change, item.target, service, item.note or "-"])
    return rows


def finding_change_rows(comparison: Comparison) -> list[list[str]]:
    """One row per change, finding and note, with every host:port it applies to."""
    grouped: dict[tuple[str, str, str, str], list[str]] = {}
    for item in comparison.findings:
        key = (item.change, STATUS_STYLE[item.status][0], item.title, item.note or "-")
        targets = grouped.setdefault(key, [])
        if item.target not in targets:
            targets.append(item.target)
    return [
        [change, level, title, ", ".join(targets), note]
        for (change, level, title, note), targets in grouped.items()
    ]


PORT_CHANGE_COLUMNS = ["Change", "Host:Port", "Service", "Note"]
FINDING_CHANGE_COLUMNS = ["Change", "Level", "Finding", "Host:Port", "Note"]


def compared_with(comparison: Comparison) -> str:
    made = f", PortGoblin {comparison.version}" if comparison.version else ""
    when = f", {comparison.generated}" if comparison.generated else ""
    return f"{comparison.file}{made}{when}"


def _comparison(console: Console, report: Report) -> None:
    """--compare: what changed since the earlier scan."""
    comparison = report.comparison
    if comparison is None:
        return
    _section(console, "Compared with an earlier scan")
    console.print(compared_with(comparison), markup=False, soft_wrap=True)
    for warning in comparison.warnings:
        console.print(f"[yellow]Warning:[/yellow] {escape(warning)}")
    for name, changes, order, columns, rows in (
        (
            "Ports",
            comparison.ports,
            PORT_CHANGES,
            PORT_CHANGE_COLUMNS,
            port_change_rows(comparison),
        ),
        (
            "Findings",
            comparison.findings,
            FINDING_CHANGES,
            FINDING_CHANGE_COLUMNS,
            finding_change_rows(comparison),
        ),
    ):
        console.print()
        console.print(f"[bold green3]{name}[/]  {change_counts(changes, order)}")
        if not rows:
            continue
        table = _change_table(columns)
        for row in rows:
            table.add_row(Text(row[0], style=CHANGE_STYLE[row[0]]), *(escape(c) for c in row[1:]))
        console.print(table)
    console.print()


def _results_by_host(console: Console, report: Report, parts: Sections) -> None:
    """One column per status except OK, as in ProbeGoblin's combined table."""
    if not (report.checks_run or report.intel_run):
        return
    per_host = host_counts(parts.all)
    addresses = [h.address for h in report.scan.live_hosts()]
    addresses += [a for a in per_host if a not in addresses]
    if not addresses:
        return
    statuses = [status for status in ORDER if status is not Status.OK]
    table = Table(
        title="Results by host",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
    )
    table.add_column("Host", no_wrap=True)
    for status in statuses:
        table.add_column(
            STATUS_STYLE[status][0].title(), justify="right", header_style=COUNT_STYLE[status]
        )
    for address in addresses:
        counts = per_host.get(address, {})
        table.add_row(
            address,
            *(
                Text(str(counts.get(s, 0)), style=COUNT_STYLE[s] if counts.get(s) else "grey50")
                for s in statuses
            ),
        )
    console.print(table)


def _hosts_table(console: Console, report: Report) -> None:
    hosts = report.scan.live_hosts()
    if not hosts:
        console.print("[bold green3]Hosts[/]  No live hosts found")
        console.print()
        return
    table = Table(
        title="Hosts",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
    )
    table.add_column("Host", no_wrap=True)
    table.add_column("Hostname", overflow="fold")
    table.add_column("TCP open")
    table.add_column("UDP open")
    table.add_column("UDP open|filtered", justify="right")
    for host in hosts:
        names = escape("\n".join(host.hostnames)) if host.hostnames else ""
        table.add_row(
            host.address,
            names,
            _port_list([p.portid for p in host.ports_in_state("tcp", "open")]),
            _port_list([p.portid for p in host.ports_in_state("udp", "open")]),
            str(len(host.ports_in_state("udp", "open|filtered"))),
        )
    console.print(table)


def _host_detail(console: Console, host: Host) -> None:
    ports = [p for p in host.ports if p.state in ("open", "open|filtered")]
    if not ports:
        return
    names = f" ({escape(', '.join(host.hostnames))})" if host.hostnames else ""
    table = Table(
        title=f"{host.address}{names}",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
    )
    table.add_column("Port", no_wrap=True)
    table.add_column("State", no_wrap=True)
    table.add_column("Service")
    table.add_column("Version")
    table.add_column("CPE", overflow="fold")
    for port in sorted(ports, key=lambda p: (p.protocol, p.portid)):
        service = port.service
        name = service.name if service and service.name else "unknown"
        if service and service.tunnel == "ssl":
            name = f"ssl/{name}"
        version = (
            " ".join(x for x in (service.product, service.version, service.extrainfo) if x)
            if service
            else ""
        )
        table.add_row(
            f"{port.portid}/{port.protocol}",
            port.state,
            escape(name),
            escape(version) or "-",
            escape("\n".join(service.cpes)) if service and service.cpes else "-",
        )
    console.print(table)


def _services(console: Console, report: Report) -> None:
    groups = group_services(report.scan, report.hostnames)
    _section(console, "Services")
    if not groups:
        console.print("  No open services found")
    for group in groups:
        console.print()
        console.print(f"[bold green3]{escape(group.name)}[/] ({len(group.entries)})")
        for entry in group.entries:
            line = Text(entry)
            if entry in group.labels:
                line.append(f"  {group.labels[entry]}", style="grey62")
            console.print(line, soft_wrap=True)
    udp_of = open_filtered_udp(report.scan)
    if udp_of:
        console.print()
        console.print(
            f"[bold green3]UDP open|filtered[/] ({len(udp_of)}, not confirmed, "
            "not in the lists above)"
        )
        console.print(", ".join(udp_of), markup=False)
    console.print()


STATUS_STYLE = {
    Status.CRITICAL: ("CRITICAL", "bold white on dark_red"),
    Status.HIGH: ("HIGH", "bold white on red3"),
    Status.MEDIUM: ("MEDIUM", "bold black on dark_orange"),
    Status.LOW: ("LOW", "bold black on yellow3"),
    Status.INFO: ("INFO", "bold white on dodger_blue3"),
    Status.MANUAL_CHECK: ("MANUAL CHECK", "bold black on gold1"),
    Status.OBSERVATION: ("OBSERVATION", "bold black on grey70"),
    Status.OK: ("OK", "bold white on green4"),
    Status.NOT_ASSESSED: ("NOT ASSESSED", "bold white on grey42"),
}
PLURAL = {
    Status.CRITICAL: ("critical", "critical"),
    Status.HIGH: ("high", "high"),
    Status.MEDIUM: ("medium", "medium"),
    Status.LOW: ("low", "low"),
    Status.INFO: ("info", "info"),
    Status.MANUAL_CHECK: ("manual check", "manual checks"),
    Status.OBSERVATION: ("observation", "observations"),
    Status.OK: ("ok", "ok"),
    Status.NOT_ASSESSED: ("not assessed", "not assessed"),
}
COUNT_STYLE = {
    Status.CRITICAL: "bold dark_red",
    Status.HIGH: "bold red3",
    Status.MEDIUM: "bold dark_orange",
    Status.LOW: "bold yellow3",
    Status.INFO: "bold dodger_blue1",
    Status.MANUAL_CHECK: "bold gold1",
    Status.OBSERVATION: "bold grey70",
    Status.OK: "bold green",
    Status.NOT_ASSESSED: "grey50",
}


def counts_text(
    counts: dict[Status, int], include_zero: bool = False, only: tuple[Status, ...] = ()
) -> Text:
    """For example "1 high | 2 medium | 3 low | 4 info", worst first."""
    statuses = [s for s in ORDER if not only or s in only]
    parts = [(s, counts.get(s, 0)) for s in statuses if include_zero or counts.get(s, 0)]
    text = Text()
    for index, (status, number) in enumerate(parts):
        if index:
            text.append(" | ", style="grey50")
        word = PLURAL[status][0 if number == 1 else 1]
        text.append(f"{number} {word}", style=COUNT_STYLE[status] if number else "grey50")
    return text


LINE_LIMIT = 5


def _limited(items: list[str], verbose: bool, limit: int = LINE_LIMIT) -> list[str]:
    if verbose or len(items) <= limit:
        return items
    return items[:limit] + [f"(+{len(items) - limit} more, --verbose shows all)"]


def _section(console: Console, title: str, extra: Text | str | None = None) -> None:
    header = Text(title, style="bold green3")
    if extra is not None:
        header.append("   ")
        header.append_text(extra if isinstance(extra, Text) else Text(extra))
    if console.color_system and not console.no_color:
        console.print(Rule(header, align="left", style="green4"))
    else:
        console.print(header)


def _finding_block(console: Console, finding: Finding, verbose: bool) -> None:
    hosts_label = host_count_label(finding.hosts)
    label, style = STATUS_STYLE[finding.status]
    head = Text("  ")
    head.append(f" {label} ", style=style)
    head.append(f"  {finding.finding_id}", style="bold")
    head.append(f"  {finding.title}", style="bold")
    head.append(f" ({hosts_label})")
    console.print(head)
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 4))
    table.add_column(style="grey62", no_wrap=True)
    table.add_column(overflow="fold")
    levels = finding.levels
    hosts = [f"{h} ({STATUS_STYLE[levels[h]][0]})" if h in levels else h for h in finding.hosts]
    table.add_row("Hosts", escape(", ".join(hosts)))
    if finding.observed:
        lines = _limited(finding.observed.splitlines(), verbose)
        table.add_row("Observed", escape("\n".join(lines)))
    table.add_row("Why", escape(finding.why_it_matters))
    room = console.width - FINDING_MARGIN
    links: dict[str, str] = {}
    if finding.remediation:
        table.add_row("Fix", escape(hold_links(finding.remediation, room, links)))
    if finding.reproduce:
        commands = "\n".join(_limited(finding.reproduce, verbose, 2))
        table.add_row("Reproduce", Text(commands, style="cyan"))
    if finding.manual_steps:
        table.add_row("Manual", escape("\n".join(finding.manual_steps)))
    if finding.references and verbose:
        references = hold_links("\n".join(finding.references), room, links)
        table.add_row("References", Text(references, style="grey62"))
    print_layout(console, table, links)
    console.print()


def _quick_wins(console: Console, parts: Sections, verbose: bool) -> None:
    counts = counts_text(parts.counts(), only=(*SEVERITIES, Status.MANUAL_CHECK))
    _section(console, "Quick wins", counts if counts.plain else Text("nothing to report", "green"))
    console.print()
    for finding in parts.quick_wins:
        _finding_block(console, finding, verbose)


def _observations(console: Console, parts: Sections, verbose: bool) -> None:
    if not parts.observations:
        return
    _section(console, "Observations", str(len(parts.observations)))
    console.print()
    for finding in parts.observations:
        _finding_block(console, finding, verbose)


def _passed(console: Console, parts: Sections) -> None:
    if not parts.passed:
        return
    _section(console, "Passed checks")
    table = _kv_table()
    for finding in parts.passed:
        table.add_row(
            f"{escape(finding.finding_id)} {escape(finding.title)}",
            host_count_label(finding.hosts),
        )
    console.print(table)
    console.print()


def _not_assessed(console: Console, report: Report, parts: Sections, verbose: bool) -> None:
    errors = report.scan.parse_errors
    if not parts.not_assessed and not errors:
        return
    _section(console, "Not assessed")
    table = _kv_table()
    table.columns[1].overflow = "fold"
    for finding in parts.not_assessed:
        reasons = (finding.observed or "").splitlines()
        hosts = f" ({host_count_label(finding.hosts)})" if finding.hosts else ""
        table.add_row(
            escape(finding.title + hosts),
            escape("\n".join(_limited(reasons, verbose))),
        )
    for error in errors:
        table.add_row("nmap output", escape(f"Not assessed: {error}"))
    console.print(table)
    console.print()


def _level_label(level: Status | None) -> Text:
    """A row's CVSS band as a coloured label; "-" for rows with only end of life."""
    if level is None:
        return Text("-")
    label, style = STATUS_STYLE[level]
    return Text(f" {label} ", style=style)


def _epss(value: float | None) -> str:
    return f"{value:.2f}" if value is not None else "-"


def latest_cell(row: VersionRow) -> str:
    """The Latest cell: the newest release with its date and where it came from, for
    example "10.6p2 (2026-07-01, GitHub openssh/openssh-portable)"."""
    return row.latest_cell or "Unknown"


def _intel_cells(row: VersionRow) -> list[str]:
    """CVEs, KEV, EPSS, Exploit-DB, Metasploit and End of life cells. A source that did not
    answer shows "?", never 0 or "-", so an unknown never reads as a clean result."""
    failed = row.cve_lookup == "failed"

    def unknown(source: str) -> bool:
        return failed or (source in row.unchecked and bool(row.cves))

    if failed:
        cves = "? (lookup failed)"
    elif row.cve_lookup == "partial":
        cves = f"{len(row.cves)}+?"
    else:
        cves = str(len(row.cves))
    kev = "?" if unknown("CISA KEV") else (str(row.kev_count) if row.kev_count else "-")
    epss = "?" if unknown("FIRST EPSS") else _epss(row.max_epss)
    if "Exploit-DB" in row.unchecked:
        edb = "?"
    else:
        edb = "?" if failed else str(row.exploit_count)
        edb += f" +{len(row.possible_exploits)}?" if row.possible_exploits else ""
    msf = (
        "?"
        if unknown("Metasploit") or "Metasploit" in row.unchecked
        else (str(row.metasploit_count) if row.metasploit_count else "-")
    )
    if row.eol:
        eol = escape(row.eol.split(" (")[0].split(" ended ")[-1])
    else:
        eol = "?" if "endoflife.date" in row.unchecked else "-"
    return [cves, kev, epss, edb, msf, eol]


def _vulnerable_versions(console: Console, report: Report, verbose: bool) -> None:
    if not report.intel_run:
        return
    rows = report.version_rows
    unchecked = [r for r in rows if not r.cves_checked]
    counts = plural(len(rows), "service")
    if unchecked:
        counts += f" | CVEs not checked for {len(unchecked)}"
    _section(console, "Vulnerable versions", counts)
    for note in report.intel_notes:
        console.print(f"  {escape(note)}")
    if not rows:
        # Every product was answered for: the CVE part of this line is known. End of life is
        # only claimed when endoflife.date answered.
        if "endoflife.date" in report.intel_missing:
            console.print(
                "  No CVE matches for the versions nmap reported. End of life not checked: "
                "endoflife.date did not answer."
            )
        else:
            console.print(
                "  No CVE matches or end-of-life releases for the versions nmap reported."
            )
        console.print()
        return
    console.print(f"  Every row is {LABEL}.")
    # The Latest column needs room: below 150 columns the other headers are shortened.
    wide = console.width >= (170 if unchecked else 150)
    edb, msf, eol = ("Exploit-DB", "Metasploit", "End of life") if wide else ("EDB", "MSF", "EOL")
    if not wide:
        console.print("  EDB = Exploit-DB, MSF = Metasploit, EOL = end of life.")
    table = Table(
        box=box.SIMPLE_HEAD, padding=(0, 1), header_style="bold green3", border_style="grey42"
    )
    table.add_column("Host:Port", no_wrap=True)
    table.add_column("Service", overflow="fold", min_width=14)
    table.add_column("Level", no_wrap=True)
    for column in ("CVEs", "KEV", "EPSS", edb, msf):
        table.add_column(column, justify="right", no_wrap=True)
    table.add_column(eol, overflow="fold", min_width=len(eol))
    table.add_column("Latest", overflow="fold")
    for row in rows:
        table.add_row(
            row.target,
            escape(row.service),
            _level_label(row.level),
            *_intel_cells(row),
            escape(latest_cell(row)),
        )
    console.print(table)
    if any(not r.cves_checked or r.unchecked for r in rows):
        console.print("  ? = not checked: the source did not answer, so the count is unknown.")
    for row in rows:
        notes = list(row.notes)
        if not verbose and not notes:
            continue
        console.print(f"  [bold]{escape(row.target)}[/bold] {escape(row.service)}")
        for note in notes:
            console.print(f"    Note: {escape(note)}")
        if verbose:
            for cve in row.cves:
                bits = [cve.cve_id, f"CVSS {cve.cvss_label}", f"EPSS {_epss(cve.epss)}"]
                if cve.kev:
                    bits.append("CISA KEV")
                if cve.metasploit:
                    bits.append("Metasploit " + ", ".join(cve.metasploit))
                if cve.exploits:
                    bits.append("Exploit-DB " + "; ".join(cve.exploits))
                console.print("    " + escape(" | ".join(bits)))
            for exploit in row.possible_exploits:
                source = "searchsploit (offline)" if row.cve_lookup == "failed" else "Exploit-DB"
                console.print(f"    Possible match (title only): {source} {escape(exploit)}")
    if any(r.possible_exploits for r in rows):
        console.print("  Exploit-DB +N? = title-only possible matches, not tied to a listed CVE.")
    if not verbose:
        console.print("  --verbose lists every CVE, Exploit-DB entry and Metasploit module.")
    console.print()


def _check_log(console: Console, report: Report) -> None:
    if not report.check_log:
        return
    table = Table(
        title="Check log (what was sent)",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
    )
    for column in ("Target", "Check", "Sent", "Result"):
        table.add_column(column, overflow="fold")
    for record in report.check_log:
        table.add_row(
            escape(record.target), escape(record.check), escape(record.sent), escape(record.result)
        )
    console.print(table)
    console.print()


def render_report(console: Console, report: Report, verbose: bool = False) -> None:
    if is_multi_host(report):
        from portgoblin.output.estate import render_estate

        render_estate(console, report, verbose)
        return
    parts = sections(report.findings)
    banner(console)
    _summary(console, report, parts.counts())
    _comparison(console, report)
    if report.checks_run or report.intel_run:
        _quick_wins(console, parts, verbose)
    _observations(console, parts, verbose)
    _vulnerable_versions(console, report, verbose)
    _results_by_host(console, report, parts)
    _hosts_table(console, report)
    if verbose:
        for host in report.scan.live_hosts():
            _host_detail(console, host)
    console.print()
    _services(console, report)
    _passed(console, parts)
    _not_assessed(console, report, parts, verbose)
    if verbose:
        _check_log(console, report)


MASKED = "<masked>"


def mask_secrets(text: str) -> str:
    """Hide secrets PortGoblin holds. The only one is NVD_API_KEY, which no check or finding
    ever writes, so this is a guard: --save, --json and --html all pass through it."""
    key = os.environ.get("NVD_API_KEY")
    if key and len(key) >= 8 and key in text:
        text = text.replace(key, MASKED)
    return text


def report_text(report: Report, verbose: bool = False, width: int = 120) -> str:
    """The report as plain text with no ANSI codes, for --save."""
    buffer = io.StringIO()
    console = Console(
        file=buffer, width=width, color_system=None, force_terminal=False, highlight=False
    )
    render_report(console, report, verbose)
    return mask_secrets(buffer.getvalue())


def save_report(path: Path, report: Report, verbose: bool = False) -> None:
    path.write_text(report_text(report, verbose), encoding="utf-8")


def render_runs(
    console: Console, runs: list[tuple[Path, RunState | None]], hint: bool = True
) -> None:
    if not runs:
        console.print("No interrupted runs.")
        return
    table = Table(box=box.SIMPLE_HEAD, header_style="bold green3", border_style="grey42")
    for column in ("Run ID", "Created (UTC)", "Status", "Mode"):
        table.add_column(column, no_wrap=True)
    for column in ("Targets", "Chunks done", "Note"):
        table.add_column(column)
    for workdir, state in runs:
        if state is None:
            table.add_row(workdir.name, "-", "unreadable", "-", "-", "-", "state file missing")
            continue
        summary = state_summary(state)
        targets = ", ".join(state.target_specs)
        if len(targets) > 40:
            targets = targets[:37] + "..."
        table.add_row(
            state.run_id,
            state.created.replace("T", " ").split("+")[0],
            state.status.value,
            state.options.mode.value,
            escape(targets),
            f"{summary['chunks_done']}/{summary['chunks_total']}",
            escape(state.error or ""),
        )
    console.print(table)
    if hint:
        console.print("Resume with: portgoblin resume <run-id>")


def render_doctor(
    console: Console,
    tools: list[ToolStatus],
    root: bool,
    cache: str,
    script_rows: list[tuple[str, str, str]],
    config_path: str,
    extra: list[tuple[str, str]] | None = None,
) -> None:
    art_banner(console)
    table = Table(
        title="Tools",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        title_style="bold green3",
        header_style="bold green3",
        border_style="grey42",
    )
    for column in ("Tool", "Status", "Version", "Path or install"):
        table.add_column(column)
    for tool in tools:
        status = "[green]Installed[/green]" if tool.found else "[red]Missing[/red]"
        where = tool.path if tool.found else tool.install
        version = tool.version or ("unknown" if tool.found else "-")
        if tool.note:
            version += f" ({tool.note})"
        table.add_row(tool.name, status, escape(version), escape(where or "-"))
    console.print(table)
    info = _kv_table()
    info.add_row("Running as root", "Yes" if root else "No (scan and resume need root)")
    info.add_row("Cache", escape(cache))
    for label, value in extra or []:
        info.add_row(escape(label), escape(value))
    info.add_row("Config", escape(config_path))
    console.print(info)
    console.print()
    if script_rows:
        scripts = Table(
            title="Allowlisted NSE scripts",
            title_justify="left",
            box=box.SIMPLE_HEAD,
            title_style="bold green3",
            header_style="bold green3",
            border_style="grey42",
        )
        for column in ("Script", "Categories", "Status"):
            scripts.add_column(column)
        for name, categories, status in script_rows:
            scripts.add_row(name, categories, status)
        console.print(scripts)
