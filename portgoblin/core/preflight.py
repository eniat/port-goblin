"""Pre-flight: root check, tool detection, time estimate and confirmation."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import shutil
import socket
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path

from portgoblin.core.engine import Mode, ScanOptions
from portgoblin.core.models import ScanResult
from portgoblin.core.targets import TargetSet

ROOT_MESSAGE = "PortGoblin needs root for SYN (-sS) and UDP (-sU) scans. Run it again with sudo."

INSTALL = {
    "nmap": "sudo apt install nmap",
    "searchsploit": "sudo apt install exploitdb",
    "metasploit": "sudo apt install metasploit-framework",
    "netexec": "sudo apt install netexec",
    "smbclient": "sudo apt install smbclient",
}

MSF_METADATA_CANDIDATES = [
    Path("/usr/share/metasploit-framework/db/modules_metadata_base.json"),
    Path("/opt/metasploit-framework/embedded/framework/db/modules_metadata_base.json"),
]


def is_root() -> bool:
    return os.geteuid() == 0


@dataclass
class ToolStatus:
    name: str
    found: bool
    path: str | None = None
    version: str | None = None
    install: str | None = None
    note: str | None = None


def _run_text(cmd: list[str], timeout: int = 15) -> str | None:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return (proc.stdout or "") + (proc.stderr or "")


def nmap_version(path: str) -> str | None:
    out = _run_text([path, "--version"])
    match = re.search(r"Nmap version (\S+)", out or "")
    return match.group(1) if match else None


def smbclient_version(path: str) -> str | None:
    out = _run_text([path, "--version"])
    match = re.search(r"Version (\S+)", out or "")
    return match.group(1) if match else None


def searchsploit_version(path: str) -> str | None:
    """searchsploit is a shell script with its version in a header comment."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            head = handle.read(4096)
    except OSError:
        return None
    match = re.search(r"Version:\s*(\S+)", head)
    return match.group(1) if match else None


def netexec_info(path: str) -> tuple[str | None, bool]:
    """Version line, and whether --shares uses the ACL check (no writes) by default.

    netexec builds that offer --file-write-check only create files when that flag is
    passed. Older builds created a directory on every share, so they are not used.
    """
    version_out = _run_text([path, "--version"]) or ""
    # The first run of netexec prints a set-up line before the version, so find the version.
    match = re.search(r"^\s*(\d+\.\d+[^\n]*)$", version_out, re.MULTILINE)
    version = match.group(1).strip() if match else None
    help_out = _run_text([path, "smb", "--help"]) or ""
    return version, "--file-write-check" in help_out


def find_msf_metadata() -> Path | None:
    candidates = list(MSF_METADATA_CANDIDATES)
    msfconsole = shutil.which("msfconsole")
    if msfconsole:
        real = Path(msfconsole).resolve()
        candidates.insert(0, real.parent / "db" / "modules_metadata_base.json")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def detect_tools() -> list[ToolStatus]:
    tools: list[ToolStatus] = []

    path = shutil.which("nmap")
    tools.append(
        ToolStatus("nmap", bool(path), path, nmap_version(path) if path else None, INSTALL["nmap"])
    )

    path = shutil.which("searchsploit")
    tools.append(
        ToolStatus(
            "searchsploit",
            bool(path),
            path,
            searchsploit_version(path) if path else None,
            INSTALL["searchsploit"],
        )
    )

    metadata = find_msf_metadata()
    tools.append(
        ToolStatus(
            "Metasploit metadata",
            metadata is not None,
            str(metadata) if metadata else None,
            None,
            INSTALL["metasploit"],
        )
    )

    path = shutil.which("netexec") or shutil.which("nxc")
    if path:
        version, acl_shares = netexec_info(path)
        note = None if acl_shares else "this build may write to shares; smbclient will be used"
        tools.append(ToolStatus("netexec", True, path, version, INSTALL["netexec"], note))
    else:
        tools.append(ToolStatus("netexec", False, install=INSTALL["netexec"]))

    path = shutil.which("smbclient")
    tools.append(
        ToolStatus(
            "smbclient",
            bool(path),
            path,
            smbclient_version(path) if path else None,
            INSTALL["smbclient"],
        )
    )
    return tools


@dataclass
class Estimate:
    tcp_seconds: float
    udp_seconds: float

    @property
    def total_seconds(self) -> float:
        return self.tcp_seconds + self.udp_seconds


# nmap scans UDP hosts in parallel groups. Most hosts answer closed UDP ports with about
# one ICMP port unreachable per second, so this is a rough guide only.
UDP_PARALLEL_HOSTS = 64
UDP_SECONDS_PER_PORT = 1.0


def estimate(host_count: int, options: ScanOptions, udp_parallel: bool) -> Estimate:
    """Rough worst case. --min-rate is a floor, so the full TCP scan should not take longer
    than hosts x 65535 / rate (before retries). Service detection is not included because
    it depends on how many ports are open."""
    tcp = host_count * 65535 / options.rate if options.tcp else 0.0
    udp = 0.0
    if options.udp:
        groups = math.ceil(host_count / UDP_PARALLEL_HOSTS)
        udp = groups * options.top_udp * UDP_SECONDS_PER_PORT
    if udp_parallel and options.tcp and options.udp:
        return Estimate(tcp, max(0.0, udp - tcp))
    return Estimate(tcp, udp)


def format_duration(seconds: float) -> str:
    seconds = int(round(seconds))
    if seconds < 60:
        return f"{seconds}s"
    minutes, _ = divmod(seconds, 60)
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def timing_label(options: ScanOptions) -> str:
    cap = f", max-rate {options.max_rate}" if options.max_rate else ""
    return f"Cautious (-T3, min-rate {options.rate}{cap})"


@dataclass
class PreflightPlan:
    target_set: TargetSet
    options: ScanOptions
    tools: list[ToolStatus]
    estimate: Estimate
    warnings: list[str] = field(default_factory=list)
    source: str | None = None  # local address traffic leaves from

    @property
    def missing_tools(self) -> list[ToolStatus]:
        return [t for t in self.tools if not t.found]


ReverseLookup = Callable[[list[str]], dict[str, str]]
REVERSE_LIMIT = 256


def reverse_names(ips: list[str], timeout: float = 5.0) -> dict[str, str]:
    """Reverse DNS names through the local resolver (no traffic to the targets). Up to
    REVERSE_LIMIT addresses, and whatever answers within the timeout."""

    def lookup(ip: str) -> tuple[str, str | None]:
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except OSError:
            return ip, None

    pool = ThreadPoolExecutor(max_workers=32)
    futures = [pool.submit(lookup, ip) for ip in ips[:REVERSE_LIMIT]]
    done, _ = wait(futures, timeout=timeout)
    pool.shutdown(wait=False, cancel_futures=True)
    names = {}
    for future in done:
        ip, name = future.result()
        if name:
            names[ip] = name
    return names


def non_public(ips: list[str]) -> list[str]:
    """Private, loopback, link-local, CGNAT and other addresses not routable on the internet."""
    return [ip for ip in ips if not ipaddress.IPv4Address(ip).is_global]


def source_address(target: str) -> str | None:
    """The local address traffic to target leaves from. A UDP connect sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target, 9))
            return sock.getsockname()[0]
    except OSError:
        return None


def _listed(items: list[str], limit: int = 5) -> str:
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


def build_plan(
    target_set: TargetSet,
    options: ScanOptions,
    tools: list[ToolStatus],
    udp_parallel: bool,
    reverse: ReverseLookup | None = None,
) -> PreflightPlan:
    from portgoblin.analysis.external import provider_from_name

    warnings = []
    if options.mode is Mode.EXTERNAL:
        for target in target_set.targets:
            if target.hostname:
                warnings.append(
                    f"{target.hostname} resolves to {', '.join(target.ips)}. Confirm these IPs "
                    "are in scope: shared hosting or CDN addresses may belong to others."
                )
        private = non_public(target_set.ips)
        if private:
            what = (
                "1 target is not a public internet address"
                if len(private) == 1
                else f"{len(private)} targets are not public internet addresses"
            )
            warnings.append(f"{what}: {_listed(private)}. Use --internal for internal networks.")
        names = reverse(target_set.ips) if reverse else {}
        for ip in target_set.ips:
            provider = provider_from_name(names[ip]) if ip in names else None
            if provider:
                warnings.append(
                    f"{ip} reverse DNS {names[ip]} looks like {provider.name}. Confirm the "
                    "address is the client's to authorise."
                )
    for name, addresses in target_set.ipv6.items():
        warnings.append(
            f"{name} also has an IPv6 address, {', '.join(addresses)}. PortGoblin scans IPv4 only."
        )
    return PreflightPlan(
        target_set, options, tools, estimate(target_set.host_count, options, udp_parallel), warnings
    )


def confirm(assume_yes: bool, ask: Callable[[str], str]) -> bool:
    """Proceed? [y/N]. Anything but y or yes is a no."""
    if assume_yes:
        return True
    try:
        answer = ask("Proceed? [y/N] ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def reachability_targets(result: ScanResult, limit: int = 5) -> list[tuple[str, int]]:
    """Up to `limit` imported hosts, each with one known open TCP port."""
    picks = []
    for host in result.live_hosts():
        ports = host.ports_in_state("tcp", "open")
        if ports:
            picks.append((host.address, ports[0].portid))
        if len(picks) >= limit:
            break
    return picks


def tcp_connect(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def check_reachability(
    result: ScanResult,
    timeout: float,
    connect: Callable[[str, int, float], bool] | None = None,
    limit: int = 5,
) -> tuple[bool, list[tuple[str, int, bool]]]:
    """TCP connect to up to `limit` imported hosts. True if any answered."""
    connect = connect or tcp_connect
    attempts = [(h, p, connect(h, p, timeout)) for h, p in reachability_targets(result, limit)]
    return any(ok for _, _, ok in attempts), attempts


NOT_REACHABLE = "Not assessed: hosts not reachable from this machine"
