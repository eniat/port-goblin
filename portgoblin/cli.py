"""PortGoblin command line interface."""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape

from portgoblin import TAGLINE, __version__
from portgoblin.analysis import compare as comparing
from portgoblin.analysis.compare import CompareError, Earlier
from portgoblin.analysis.external import external_findings, ipv6_findings, join_exposures
from portgoblin.analysis.services import web_targets as find_web_targets
from portgoblin.analysis.services import web_targets_text
from portgoblin.analysis.versions import IntelResult, Sources, VersionIntel
from portgoblin.core import datafiles, preflight
from portgoblin.core.config import (
    Config,
    ConfigError,
    cache_dir,
    data_dir,
    load_config,
    runs_dir,
)
from portgoblin.core.engine import (
    EARLIER_FILE,
    Engine,
    Mode,
    RunNotFoundError,
    RunStatus,
    ScanOptions,
    list_runs,
    new_run_id,
)
from portgoblin.core.followup import FollowUpContext, FollowUps
from portgoblin.core.models import CheckRecord, Finding, Report, ScanResult, Status
from portgoblin.core.nmap_parser import parse_many
from portgoblin.core.nmap_runner import NmapError, NmapRunner, find_script_db, parse_script_db
from portgoblin.core.targets import (
    TargetError,
    build_target_set,
    read_target_file,
    resolve_ipv6,
    split_specs,
)
from portgoblin.intelligence.cache import USER_AGENT, FetchError, JsonCache
from portgoblin.intelligence.eol import EOL_URL, load_eol
from portgoblin.intelligence.epss import epss_scores
from portgoblin.intelligence.exploitdb import INSTALL as INSTALL_EXPLOITDB
from portgoblin.intelligence.exploitdb import ExploitDb
from portgoblin.intelligence.kev import KEV_URL, load_kev
from portgoblin.intelligence.latest import LatestLookup
from portgoblin.intelligence.metasploit import INSTALL as INSTALL_MSF
from portgoblin.intelligence.metasploit import MetasploitIndex
from portgoblin.intelligence.nvd import NvdClient
from portgoblin.output import export, terminal

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode=None,
    help=f"PortGoblin: {TAGLINE}. nmap scanning and triage for infrastructure tests.",
)

EXIT_INTERRUPTED = 130


class State:
    config_path: Path | None = None


STATE = State()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"PortGoblin {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show the version."
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        metavar="FILE",
        help="Config file (default: PORTGOBLIN_CONFIG, then the usual paths).",
    ),
) -> None:
    STATE.config_path = config


def _fail(console: Console, message: str, code: int = 1) -> typer.Exit:
    console.print(f"[red]Error:[/red] {escape(message)}")
    return typer.Exit(code)


def _load_config(console: Console) -> tuple[Config, str]:
    try:
        config, path = load_config(STATE.config_path)
    except ConfigError as exc:
        raise _fail(console, str(exc)) from exc
    return config, str(path) if path else "built-in defaults"


@dataclass
class Outputs:
    """Where the report is written besides the terminal: --save, --json, --html and
    --web-targets."""

    save: Path | None = None
    json: Path | None = None
    html: Path | None = None
    web_targets: Path | None = None

    def label(self) -> str | None:
        paths = [str(p) for p in (self.save, self.json, self.html, self.web_targets) if p]
        return ", ".join(paths) or None


def timestamped(path: Path) -> Path:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    return path.with_name(f"{path.stem}-{stamp}{path.suffix}")


def _choose_path(console: Console, path: Path | None, assume_yes: bool, flag: str) -> Path | None:
    """Decide about an existing output file before any traffic is sent.

    An existing file is only overwritten when the tester says so. With --yes, or when they
    say no, the results go to a new name with the date and time added."""
    if path is None:
        return None
    if not path.parent.exists():
        raise _fail(console, f"Folder for {flag} does not exist: {path.parent}", 2)
    if path.is_dir():
        raise _fail(console, f"{flag} points at a folder: {path}", 2)
    if not path.exists():
        return path
    if not assume_yes and preflight.confirm(
        False, lambda _: console.input(f"{path} exists. Overwrite? [y/N] ")
    ):
        return path
    new = timestamped(path)
    console.print(f"{escape(str(path))} exists. Results will be saved to {escape(str(new))}")
    return new


def _choose_outputs(
    console: Console,
    save: Path | None,
    json_out: Path | None,
    html_out: Path | None,
    web_targets: Path | None,
    assume_yes: bool,
) -> Outputs:
    return Outputs(
        _choose_path(console, save, assume_yes, "--save"),
        _choose_path(console, json_out, assume_yes, "--json"),
        _choose_path(console, html_out, assume_yes, "--html"),
        _choose_path(console, web_targets, assume_yes, "--web-targets"),
    )


def _load_earlier(console: Console, path: Path | None) -> Earlier | None:
    """The --compare file, read before any traffic is sent."""
    if path is None:
        return None
    try:
        return comparing.load(path)
    except CompareError as exc:
        raise _fail(console, str(exc), 2) from exc


def _compare(report: Report, earlier: Earlier | None, name: str) -> None:
    if earlier is not None:
        now = Earlier.model_validate(export.document(report))
        report.comparison = comparing.compare(earlier, now, report, name)


def _intel_label(no_intel: bool) -> str:
    if no_intel:
        return "No (--no-intel)"
    key = "NVD_API_KEY set" if os.environ.get("NVD_API_KEY") else "no NVD_API_KEY, slower"
    return (
        f"Yes: product versions are sent to NVD, FIRST and endoflife.date ({key}); "
        "latest releases are read from GitHub"
    )


def make_intel(config: Config, progress=None) -> VersionIntel:
    intel = config.intelligence
    cache = JsonCache(cache_dir(), intel.cache_ttl_hours)
    timeout = intel.request_timeout
    nvd = NvdClient(cache, timeout, intel.nvd_delay_no_key, intel.nvd_delay_with_key)
    searchsploit = shutil.which("searchsploit")
    msf_path = preflight.find_msf_metadata()
    sources = Sources(
        nvd=nvd,
        kev=lambda: load_kev(cache, timeout),
        epss=lambda cves: epss_scores(cves, cache, timeout),
        eol=lambda: load_eol(cache, intel.eol_aliases, timeout),
        exploitdb=ExploitDb(searchsploit) if searchsploit else None,
        metasploit=(lambda: MetasploitIndex.load(msf_path)) if msf_path else None,
        latest=LatestLookup(cache, timeout),
    )
    return VersionIntel(sources, progress, intel.max_cves_shown)


def _run_intel(config: Config, result: ScanResult, reporter) -> IntelResult:
    key = "intel"
    label = "Version intelligence"
    if reporter:
        reporter.phase_start(key, label)

    def progress(text: str) -> None:
        if reporter and hasattr(reporter, "set_label"):
            reporter.set_label(key, f"{label}: {text}")

    try:
        return asyncio.run(make_intel(config, progress).run(result))
    finally:
        if reporter:
            reporter.phase_end(key)


def load_script_db() -> dict[str, set[str]]:
    path = find_script_db()
    if path is None:
        return {}
    return parse_script_db(path.read_text(encoding="utf-8", errors="replace"))


def make_followups(
    config: Config, workdir: Path, reporter, is_root: bool, max_rate: int | None = None
) -> FollowUps:
    return FollowUps(
        config,
        NmapRunner(config.scan.interrupt_grace_seconds),
        workdir,
        load_script_db(),
        FollowUpContext(config, is_root),
        reporter,
        max_rate=max_rate,
    )


def _scan_report(
    engine: Engine,
    result: ScanResult,
    interrupted: bool,
    followups: FollowUps | None = None,
    intel: IntelResult | None = None,
) -> Report:
    state = engine.state
    findings = (followups.findings if followups else []) + (intel.findings if intel else [])
    if state.options.mode is Mode.EXTERNAL:
        findings = join_exposures(
            findings + external_findings(result, intel.kev if intel else None)
        )
    findings += ipv6_findings(state.ipv6, state.hostnames)
    return Report(
        source="scan",
        mode=state.options.mode.value,
        timing=preflight.timing_label(state.options),
        targets=state.target_specs,
        host_count=state.host_count,
        excluded_count=state.excluded_count,
        scope_ips=state.scope_ips,
        excluded_ips=state.excluded_ips,
        max_rate=state.options.max_rate,
        scan=result,
        hostnames=state.hostnames,
        findings=findings,
        duration_seconds=state.elapsed_seconds,
        interrupted=interrupted,
        run_id=state.run_id,
        tcp_scanned=state.options.tcp,
        udp_scanned=state.options.udp,
        top_udp=state.options.top_udp if state.options.udp else None,
        ipv6=state.ipv6,
        checks_run=followups is not None,
        checked=followups.checked if followups else set(),
        check_log=followups.ctx.records if followups else [],
        intel_run=intel is not None,
        version_rows=intel.rows if intel else [],
        intel_missing=intel.missing if intel else [],
        intel_notes=intel.notes if intel else [],
    )


def _write(console: Console, path: Path, text: str, what: str) -> None:
    try:
        path.write_text(text, encoding="utf-8")
        console.print(f"{what} {escape(str(path))}")
    except OSError as exc:
        console.print(f"[red]Could not save to {escape(str(path))}: {exc.strerror}[/red]")


def _output(console: Console, report: Report, outputs: Outputs, verbose: bool) -> None:
    console.print()
    terminal.render_report(console, report, verbose)
    if outputs.save:
        _write(console, outputs.save, terminal.report_text(report, verbose), "Saved to")
    if outputs.json:
        _write(console, outputs.json, export.to_json(report), "JSON saved to")
    if outputs.html:
        _write(console, outputs.html, export.to_html(report), "HTML report saved to")
    if outputs.web_targets:
        urls, left_out = find_web_targets(report.scan, report.hostnames)
        what = f"{len(urls)} web target{'' if len(urls) == 1 else 's'} saved to"
        _write(console, outputs.web_targets, web_targets_text(urls), what)
        if left_out:
            console.print(
                f"Left out of the web targets: {', '.join(left_out)} looks like a CDN. Give the "
                "hostname as the target to include it."
            )


def _execute(
    console: Console,
    engine: Engine,
    outputs: Outputs,
    verbose: bool,
    earlier: Earlier | None = None,
) -> None:
    earlier_name = engine.state.compare_path or ""
    followups: FollowUps | None = None
    intel: IntelResult | None = None
    try:
        with terminal.RichReporter(console) as reporter:
            engine.reporter = reporter
            result = asyncio.run(engine.run())
            if engine.state.options.checks:
                followups = make_followups(
                    engine.config,
                    engine.workdir / "checks",
                    reporter,
                    preflight.is_root(),
                    engine.state.options.max_rate,
                )
                asyncio.run(followups.run(result))
            if engine.state.options.intel:
                intel = _run_intel(engine.config, result, reporter)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted. Running processes stopped.[/yellow]")
        engine.state.status = RunStatus.INTERRUPTED
        engine.save_state()
        report = _scan_report(engine, engine.collect(tolerant=True), True, followups)
        _compare(report, earlier, earlier_name)
        _output(console, report, outputs, verbose)
        console.print(f"Working directory kept: {escape(str(engine.workdir))}")
        console.print(f"Resume with: portgoblin resume {engine.state.run_id}")
        raise typer.Exit(EXIT_INTERRUPTED) from None
    except NmapError as exc:
        console.print(f"[red]Scan stopped:[/red] {escape(str(exc))}")
        report = _scan_report(engine, engine.collect(tolerant=True), True, followups)
        _compare(report, earlier, earlier_name)
        _output(console, report, outputs, verbose)
        console.print(f"Working directory kept: {escape(str(engine.workdir))}")
        console.print(f"Resume with: portgoblin resume {engine.state.run_id}")
        raise typer.Exit(1) from None

    report = _scan_report(engine, result, False, followups, intel)
    _compare(report, earlier, earlier_name)
    _output(console, report, outputs, verbose)
    if engine.state.keep_raw:
        copied = engine.keep_raw_files(Path(engine.state.keep_raw))
        console.print(
            f"Raw nmap files kept: {len(copied)} files in {escape(engine.state.keep_raw)}"
        )
    engine.cleanup()


@app.command()
def scan(
    targets: list[str] | None = typer.Argument(
        None, metavar="TARGET", help="IPs, CIDRs, ranges (10.0.0.1-50) or hostnames."
    ),
    target_file: Path | None = typer.Option(
        None, "-f", "--file", metavar="FILE", help="File of targets, one or more per line."
    ),
    exclude: list[str] | None = typer.Option(
        None,
        "--exclude",
        metavar="TARGETS",
        help="Targets to exclude (comma-separated, repeatable).",
    ),
    exclude_file: Path | None = typer.Option(
        None, "--exclude-file", metavar="FILE", help="File of targets to exclude."
    ),
    internal: bool = typer.Option(
        False, "--internal", help="Internal test: host discovery first, no exposure findings."
    ),
    external: bool = typer.Option(
        False, "--external", help="External test, the default: -Pn, no host discovery."
    ),
    tcp_only: bool = typer.Option(False, "--tcp-only", help="Skip the UDP scan."),
    udp_only: bool = typer.Option(False, "--udp-only", help="Skip the TCP scans."),
    top_udp: int | None = typer.Option(
        None,
        "--top-udp",
        min=1,
        max=65535,
        metavar="N",
        help="Top UDP ports to scan (default 200).",
    ),
    rate: int | None = typer.Option(
        None,
        "--rate",
        min=1,
        metavar="PPS",
        help="nmap --min-rate for the full TCP scan (default 100 external, 300 internal).",
    ),
    max_rate: int | None = typer.Option(
        None,
        "--max-rate",
        min=1,
        metavar="PPS",
        help="nmap --max-rate cap on every nmap call, for rules of engagement.",
    ),
    no_checks: bool = typer.Option(False, "--no-checks", help="Skip follow-up checks."),
    no_intel: bool = typer.Option(
        False, "--no-intel", help="Skip version intelligence (NVD, KEV, EPSS, Exploit-DB)."
    ),
    save: Path | None = typer.Option(
        None, "--save", metavar="FILE", help="Also write the output as plain text."
    ),
    json_out: Path | None = typer.Option(
        None, "--json", metavar="FILE", help="Also write the results as JSON."
    ),
    html_out: Path | None = typer.Option(
        None, "--html", metavar="FILE", help="Also write an HTML report."
    ),
    web_targets: Path | None = typer.Option(
        None,
        "--web-targets",
        metavar="FILE",
        help="Also write the web services as URLs, one per line, for probegoblin scan -f.",
    ),
    compare: Path | None = typer.Option(
        None,
        "--compare",
        metavar="OLD.json",
        help="Show what changed since an earlier --json file.",
    ),
    keep_raw: Path | None = typer.Option(
        None,
        "--keep-raw",
        metavar="DIR",
        help="Copy raw nmap files to this folder before clean-up.",
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the Proceed? prompt."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show every port per host."),
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """Scan targets: discovery, all TCP ports, service detection and top UDP ports."""
    console = terminal.make_console(no_color)
    if internal and external:
        raise _fail(console, "Choose one of --internal or --external (external is the default).", 2)
    if tcp_only and udp_only:
        raise _fail(console, "--tcp-only and --udp-only cannot be used together.", 2)
    if not preflight.is_root():
        raise _fail(console, preflight.ROOT_MESSAGE)
    config, _ = _load_config(console)

    try:
        specs = split_specs(targets or [])
        if target_file:
            specs += read_target_file(target_file)
        exclude_specs = split_specs(exclude or [])
        if exclude_file:
            exclude_specs += read_target_file(exclude_file)
        target_set = build_target_set(
            specs, exclude_specs, config.scan.max_hosts, resolver6=resolve_ipv6
        )
    except TargetError as exc:
        raise _fail(console, str(exc), 2) from exc

    outputs = _choose_outputs(console, save, json_out, html_out, web_targets, yes)
    earlier = _load_earlier(console, compare)
    mode = Mode.INTERNAL if internal else Mode.EXTERNAL
    options = ScanOptions(
        mode=mode,
        rate=min(
            rate or (config.rates.internal if internal else config.rates.external),
            max_rate or 1_000_000,
        ),
        max_rate=max_rate,
        top_udp=top_udp or config.scan.top_udp,
        tcp=not udp_only,
        udp=not tcp_only,
        udp_parallel=config.scan.udp_parallel,
        checks=not no_checks,
        intel=not no_intel,
        stats_every=config.scan.stats_every,
    )
    tools = preflight.detect_tools()
    plan = preflight.build_plan(
        target_set,
        options,
        tools,
        config.scan.udp_parallel,
        preflight.reverse_names if mode is Mode.EXTERNAL else None,
    )
    plan.source = preflight.source_address(target_set.ips[0])
    checks = "No (--no-checks)" if no_checks else "Yes (read-only, one attempt per service)"
    terminal.art_banner(console)
    terminal.render_preflight(console, plan, checks, outputs.label(), _intel_label(no_intel))
    if not any(t.name == "nmap" and t.found for t in tools):
        raise _fail(console, f"nmap is not installed ({preflight.INSTALL['nmap']})")
    if not preflight.confirm(yes, console.input):
        console.print("Stopped. No traffic was sent.")
        raise typer.Exit(1)

    engine = Engine.create(
        runs_dir(),
        target_set,
        options,
        config,
        NmapRunner(config.scan.interrupt_grace_seconds),
        save_path=str(outputs.save) if outputs.save else None,
        keep_raw=str(keep_raw) if keep_raw else None,
        json_path=str(outputs.json) if outputs.json else None,
        html_path=str(outputs.html) if outputs.html else None,
        web_targets_path=str(outputs.web_targets) if outputs.web_targets else None,
        compare=compare,
    )
    console.print(f"Run {engine.state.run_id} started")
    _execute(console, engine, outputs, verbose, earlier)


@app.command()
def resume(
    run_id: str = typer.Argument(..., metavar="RUN_ID", help="Run ID from portgoblin runs."),
    json_out: Path | None = typer.Option(
        None, "--json", metavar="FILE", help="Also write the results as JSON."
    ),
    html_out: Path | None = typer.Option(
        None, "--html", metavar="FILE", help="Also write an HTML report."
    ),
    web_targets: Path | None = typer.Option(
        None,
        "--web-targets",
        metavar="FILE",
        help="Also write the web services as URLs, one per line, for probegoblin scan -f.",
    ),
    compare: Path | None = typer.Option(
        None,
        "--compare",
        metavar="OLD.json",
        help="Show what changed since an earlier --json file.",
    ),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the Proceed? prompt."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show every port per host."),
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """Continue an interrupted run."""
    console = terminal.make_console(no_color)
    if not preflight.is_root():
        raise _fail(console, preflight.ROOT_MESSAGE)
    config, _ = _load_config(console)
    try:
        engine = Engine.load(
            runs_dir(), run_id, config, NmapRunner(config.scan.interrupt_grace_seconds)
        )
    except RunNotFoundError as exc:
        raise _fail(console, str(exc), 2) from exc
    state = engine.state
    terminal.art_banner(console)
    terminal.render_runs(console, [(engine.workdir, state)], hint=False)
    console.print(
        f"Mode {state.options.mode.value}, {state.host_count} hosts, "
        f"{', '.join(state.target_specs)}"
    )
    if not preflight.confirm(yes, console.input):
        console.print("Stopped. No traffic was sent.")
        raise typer.Exit(1)
    # The output files of an interrupted run belong to that run, so they are overwritten.
    # Outputs given now add to (or replace) the ones chosen at the start.
    outputs = Outputs(
        Path(state.save_path) if state.save_path else None,
        _choose_path(console, json_out, yes, "--json") if json_out else None,
        _choose_path(console, html_out, yes, "--html") if html_out else None,
        _choose_path(console, web_targets, yes, "--web-targets") if web_targets else None,
    )
    if outputs.json is None and state.json_path:
        outputs.json = Path(state.json_path)
    if outputs.html is None and state.html_path:
        outputs.html = Path(state.html_path)
    if outputs.web_targets is None and state.web_targets_path:
        outputs.web_targets = Path(state.web_targets_path)
    earlier = _load_earlier(console, compare or engine.earlier_file)
    if compare:
        state.compare_path = str(compare)
        shutil.copyfile(compare, engine.workdir / EARLIER_FILE)
    _execute(console, engine, outputs, verbose, earlier)


@app.command("import")
def import_(
    files: list[Path] = typer.Argument(
        ..., metavar="XML", help="nmap XML files (TCP, UDP or both)."
    ),
    no_checks: bool = typer.Option(False, "--no-checks", help="Skip follow-up checks."),
    no_intel: bool = typer.Option(
        False, "--no-intel", help="Skip version intelligence (NVD, KEV, EPSS, Exploit-DB)."
    ),
    save: Path | None = typer.Option(
        None, "--save", metavar="FILE", help="Also write the output as plain text."
    ),
    json_out: Path | None = typer.Option(
        None, "--json", metavar="FILE", help="Also write the results as JSON."
    ),
    html_out: Path | None = typer.Option(
        None, "--html", metavar="FILE", help="Also write an HTML report."
    ),
    web_targets: Path | None = typer.Option(
        None,
        "--web-targets",
        metavar="FILE",
        help="Also write the web services as URLs, one per line, for probegoblin scan -f.",
    ),
    compare: Path | None = typer.Option(
        None,
        "--compare",
        metavar="OLD.json",
        help="Show what changed since an earlier --json file.",
    ),
    internal: bool = typer.Option(
        False, "--internal", help="The scan was internal: no exposure or provider findings."
    ),
    max_rate: int | None = typer.Option(
        None,
        "--max-rate",
        min=1,
        metavar="PPS",
        help="nmap --max-rate cap on follow-up checks.",
    ),
    yes: bool = typer.Option(
        False, "--yes", "-y", help="Skip the Proceed? prompt before follow-up checks."
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show every port per host."),
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """Analyse existing nmap XML files instead of scanning."""
    console = terminal.make_console(no_color)
    terminal.art_banner(console)
    outputs = _choose_outputs(console, save, json_out, html_out, web_targets, yes)
    earlier = _load_earlier(console, compare)
    result = parse_many(files)
    if not result.hosts and len(result.parse_errors) == len(files):
        for error in result.parse_errors:
            console.print(f"[red]Not assessed:[/red] {escape(error)}")
        raise typer.Exit(1)
    findings: list[Finding] = []
    followups: FollowUps | None = None
    intel: IntelResult | None = None
    if not no_checks:
        followups = _import_checks(console, result, yes, findings, max_rate)
    if not no_intel and not (followups and followups.interrupted):
        config, _ = _load_config(console)
        try:
            with terminal.RichReporter(console) as reporter:
                intel = _run_intel(config, result, reporter)
        except KeyboardInterrupt:
            console.print("\n[yellow]Version intelligence interrupted.[/yellow]")
        if intel:
            findings += intel.findings
    if not internal:
        findings += external_findings(result, intel.kev if intel else None)
    findings += followups.findings if followups else []
    if not internal:
        findings = join_exposures(findings)
    report = Report(
        source="import",
        mode=(Mode.INTERNAL if internal else Mode.EXTERNAL).value,
        max_rate=max_rate,
        imported_files=[str(f) for f in files],
        scan=result,
        findings=findings,
        tcp_scanned=any(p.protocol == "tcp" for h in result.hosts.values() for p in h.ports),
        udp_scanned=any(p.protocol == "udp" for h in result.hosts.values() for p in h.ports),
        checks_run=followups is not None,
        checked=followups.checked if followups else set(),
        check_log=followups.ctx.records if followups else [],
        intel_run=intel is not None,
        version_rows=intel.rows if intel else [],
        intel_missing=intel.missing if intel else [],
        intel_notes=intel.notes if intel else [],
    )
    _compare(report, earlier, str(compare))
    _output(console, report, outputs, verbose)
    if followups and followups.interrupted:
        raise typer.Exit(EXIT_INTERRUPTED)


def _import_checks(
    console: Console,
    result: ScanResult,
    yes: bool,
    findings: list[Finding],
    max_rate: int | None = None,
) -> FollowUps | None:
    """Follow-up checks for imported hosts, after a prompt: they send traffic."""
    config, _ = _load_config(console)
    workdir = data_dir() / "imports" / new_run_id()
    followups = make_followups(config, workdir, None, preflight.is_root(), max_rate)
    plan = followups.plan(result)
    if not plan:
        console.print("No imported service matches a follow-up check.")
        return None
    terminal.render_import_preflight(console, plan, preflight.detect_tools(), preflight.is_root())
    if not preflight.confirm(yes, console.input):
        console.print("Follow-up checks skipped. No traffic was sent.")
        findings.append(_not_assessed_checks("Not assessed: skipped at the Proceed? prompt"))
        return None
    reachable, attempts = preflight.check_reachability(result, config.timeouts.reachability)
    for host, port, ok in attempts:
        followups.ctx.record(
            CheckRecord(
                target=f"{host}:{port}",
                check="reachability",
                sent="TCP connect",
                result="connected" if ok else "no connection",
            )
        )
    if attempts and not reachable:
        findings.append(_not_assessed_checks(preflight.NOT_REACHABLE, [h for h, _, _ in attempts]))
        return followups
    try:
        with terminal.RichReporter(console) as reporter:
            followups.reporter = reporter
            asyncio.run(followups.run(result))
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted. Results so far:[/yellow]")
        followups.interrupted = True
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return followups


def _not_assessed_checks(reason: str, hosts: list[str] | None = None) -> Finding:
    return Finding(
        prefix="CHK",
        check="follow-up",
        title="Follow-up checks",
        status=Status.NOT_ASSESSED,
        hosts=hosts or [],
        observed=reason,
        why_it_matters="No follow-up checks ran, so quick wins are not assessed.",
    )


@app.command()
def runs(
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """List interrupted runs that can be resumed."""
    console = terminal.make_console(no_color)
    terminal.render_runs(console, list_runs(runs_dir()))


def _cache_summary() -> str:
    directory = cache_dir()
    files = [p for p in directory.rglob("*") if p.is_file()] if directory.is_dir() else []
    if not files:
        return f"{directory} (empty)"
    newest = max(p.stat().st_mtime for p in files)
    stamp = datetime.fromtimestamp(newest).strftime("%Y-%m-%d %H:%M")
    return f"{directory} (last updated {stamp})"


def _script_rows(config: Config) -> list[tuple[str, str, str]]:
    db_path = find_script_db()
    if db_path is None:
        return [(name, "-", "script.db not found") for name in config.nse.allowlist]
    db = parse_script_db(db_path.read_text(encoding="utf-8", errors="replace"))
    rows = []
    for name in config.nse.allowlist:
        categories = db.get(name)
        if categories is None:
            rows.append((name, "-", "Not installed"))
            continue
        unsafe = categories & {"brute", "dos", "exploit", "intrusive"}
        if not unsafe:
            status = "OK (safe)" if "safe" in categories else "OK"
        elif name in config.nse.confirmed_non_safe:
            status = "Confirmed by tester"
        else:
            status = "Blocked: not confirmed"
        rows.append((name, ", ".join(sorted(categories)), status))
    return rows


@app.command()
def doctor(
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """Show installed tools, versions, root status and the cache date."""
    console = terminal.make_console(no_color)
    config, config_path = _load_config(console)
    terminal.render_doctor(
        console,
        preflight.detect_tools(),
        preflight.is_root(),
        _cache_summary(),
        _script_rows(config),
        config_path,
        _intel_status(config),
    )


def _intel_status(config: Config) -> list[tuple[str, str]]:
    cache = JsonCache(cache_dir(), config.intelligence.cache_ttl_hours)
    rows = [
        (
            "NVD_API_KEY",
            "Set" if os.environ.get("NVD_API_KEY") else "Not set (NVD lookups are slower)",
        )
    ]
    kev = cache.get("kev", KEV_URL, allow_stale=True)
    saved = cache.saved_at("kev", KEV_URL)
    if kev and saved:
        stamp = datetime.fromtimestamp(saved).strftime("%Y-%m-%d %H:%M")
        rows.append(("KEV catalogue", f"version {kev.get('catalogVersion')}, fetched {stamp}"))
    else:
        rows.append(("KEV catalogue", "Not cached (portgoblin update fetches it)"))
    saved = cache.saved_at("eol", EOL_URL)
    rows.append(
        (
            "endoflife.date",
            (
                f"fetched {datetime.fromtimestamp(saved).strftime('%Y-%m-%d %H:%M')}"
                if saved
                else "Not cached (portgoblin update fetches it)"
            ),
        )
    )
    rows.append(
        (
            "Latest sources",
            f"{datafiles.origin(datafiles.LATEST_SOURCES)} copy"
            + (", GITHUB_TOKEN set" if os.environ.get("GITHUB_TOKEN") else ""),
        )
    )
    return rows


LATEST_SOURCES_URL = (
    "https://raw.githubusercontent.com/eniat/port-goblin/main/portgoblin/data/"
    + datafiles.LATEST_SOURCES
)


def update_latest_sources(timeout: float, fetch=None) -> str:
    """Fetch latest_sources.toml from PortGoblin's repository, validate it, then replace the
    updated copy. A file that does not validate is never written."""
    import urllib.request

    if fetch is None:

        def fetch(url: str) -> str:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            try:
                with urllib.request.urlopen(request, timeout=timeout) as response:
                    return response.read().decode("utf-8")
            except OSError as exc:
                raise FetchError(str(getattr(exc, "reason", exc))) from exc

    text = fetch(LATEST_SOURCES_URL)
    entries = datafiles.validate_latest_sources(text)
    target = datafiles.user_copy(datafiles.LATEST_SOURCES)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(target)
    datafiles.latest_sources.cache_clear()
    return f"{len(entries)} entries, updated from GitHub"


@app.command()
def update(
    no_color: bool = typer.Option(False, "--no-color", help="Plain output with no colour."),
) -> None:
    """Refresh KEV, endoflife.date and latest-release sources, update Exploit-DB, find
    Metasploit."""
    console = terminal.make_console(no_color)
    terminal.art_banner(console)
    config, _ = _load_config(console)
    intel = config.intelligence
    cache = JsonCache(cache_dir(), intel.cache_ttl_hours)
    failed = False
    try:
        catalogue = load_kev(cache, intel.request_timeout, refresh=True)
        console.print(f"KEV: catalogue {catalogue.version}, {len(catalogue.entries)} CVEs")
    except FetchError as exc:
        failed = True
        console.print(f"[red]KEV: could not fetch the feed ({escape(str(exc))})[/red]")
    try:
        index = load_eol(cache, intel.eol_aliases, intel.request_timeout, refresh=True)
        console.print(f"endoflife.date: {len(index.products)} products")
    except FetchError as exc:
        failed = True
        console.print(f"[red]endoflife.date: could not fetch ({escape(str(exc))})[/red]")
    try:
        console.print(f"Latest sources: {update_latest_sources(intel.request_timeout)}")
    except (FetchError, OSError, ValueError) as exc:
        failed = True
        console.print(
            f"[red]Latest sources: could not update ({escape(str(exc))}); "
            f"the {datafiles.origin(datafiles.LATEST_SOURCES)} copy stays in use[/red]"
        )
    searchsploit = shutil.which("searchsploit")
    if searchsploit:
        console.print("Exploit-DB: running searchsploit -u (it may ask for your sudo password)")
        code = subprocess.run([searchsploit, "-u"], check=False).returncode
        # searchsploit documents exit code 6 as "updated packages".
        if code not in (0, 6):
            failed = True
            console.print(f"[red]Exploit-DB: searchsploit -u exited with code {code}[/red]")
    else:
        console.print(f"Exploit-DB: searchsploit not found ({INSTALL_EXPLOITDB})")
    msf = preflight.find_msf_metadata()
    console.print(
        f"Metasploit: metadata at {msf}"
        if msf
        else f"Metasploit: metadata not found ({INSTALL_MSF})"
    )
    if failed:
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
