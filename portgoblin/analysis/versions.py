"""Version intelligence: NVD CVEs for nmap's CPEs, joined with KEV, EPSS, Exploit-DB,
Metasploit and endoflife.date. Every result is version-based and unconfirmed."""

from __future__ import annotations

import asyncio
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date

from portgoblin.core.models import (
    Finding,
    Port,
    ScanResult,
    Status,
    VersionCve,
    VersionRow,
    cvss_level,
)
from portgoblin.intelligence import exploitdb, metasploit
from portgoblin.intelligence.cache import FetchError
from portgoblin.intelligence.eol import EolIndex
from portgoblin.intelligence.exploitdb import ExploitDb, SearchsploitError
from portgoblin.intelligence.kev import KevCatalogue
from portgoblin.intelligence.latest import Latest, LatestLookup, outdated
from portgoblin.intelligence.metasploit import MetasploitIndex
from portgoblin.intelligence.nvd import CpeResult, NvdClient, cpe22_to_23, cpe_version
from portgoblin.output import markdown

LABEL = "version-based, unconfirmed, distro backports possible"
OFFLINE = "searchsploit (offline)"
KEV, EPSS, EDB, MSF, EOL = "CISA KEV", "FIRST EPSS", "Exploit-DB", "Metasploit", "endoflife.date"
DISTRO_RE = re.compile(
    r"\b(Ubuntu|Debian|Red Hat|RHEL|CentOS|Rocky|AlmaLinux|SUSE|Fedora)\b|"
    r"\b(deb\d+u\d+|\d+ubuntu\d|el\d+)\b",
    re.IGNORECASE,
)


def versioned_cpes(port: Port) -> list[str]:
    out = []
    for cpe in port.service.cpes if port.service else []:
        cpe23 = cpe22_to_23(cpe)
        if cpe23 and cpe_version(cpe23) and cpe23 not in out:
            out.append(cpe23)
    return out


def short_label(port: Port) -> str:
    """Product and the first version token: 'OpenSSH 8.9p1' from 'OpenSSH 8.9p1 Ubuntu ...'.
    The distro part is kept as a note on the row."""
    service = port.service
    if not service:
        return "unknown"
    version = (service.version or "").split()
    return " ".join(x for x in (service.product, version[0] if version else "") if x) or (
        service.name or "unknown"
    )


def distro_hint(port: Port) -> str | None:
    if not port.service:
        return None
    text = " ".join(x for x in (port.service.version, port.service.extrainfo) if x)
    match = DISTRO_RE.search(text)
    return match.group(0) if match else None


@dataclass
class Sources:
    """What could be loaded. A missing source becomes a Not assessed line."""

    nvd: NvdClient
    kev: Callable[[], KevCatalogue]
    epss: Callable[[list[str]], dict[str, float]]
    eol: Callable[[], EolIndex]
    exploitdb: ExploitDb | None = None
    metasploit: Callable[[], MetasploitIndex] | None = None
    today: date | None = None
    # Latest releases from each product's own source (latest_sources.toml). Without it,
    # latest comes from endoflife.date only.
    latest: LatestLookup | None = None


@dataclass
class IntelResult:
    rows: list[VersionRow] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)  # KEV, Metasploit, EOL, Not assessed
    missing: list[str] = field(default_factory=list)  # sources that did not answer at all
    notes: list[str] = field(default_factory=list)  # for example cached copies used


@dataclass
class NvdOutcome:
    """NVD answers per CPE. A CPE is in exactly one of results or failed."""

    results: dict[str, CpeResult] = field(default_factory=dict)
    failed: dict[str, str] = field(default_factory=dict)  # CPE -> why NVD did not answer
    cached: dict[str, str] = field(default_factory=dict)  # CPE -> why the cache was used


MARKDOWN_COLUMNS = ["Host", "Software", "Installed version", "Latest version", "CVEs"]


def host_label(target: str) -> str:
    """ip:port/proto, as the multi-host layout labels a port."""
    return target if target.endswith(("/tcp", "/udp")) else f"{target}/tcp"


def latest_label(row: VersionRow, eol: bool = False) -> str:
    """The Markdown Latest version cell. eol: the row is shown for its end-of-life
    component, which may be a part of the service rather than the service itself."""
    if eol and row.eol:
        latest = row.eol_latest
        return f"Unsupported (latest {latest})" if latest else "Unsupported"
    if row.successor:
        return f"Replaced by {row.successor}"
    if row.unsupported:
        return f"Unsupported (latest {row.latest})" if row.latest else "Unsupported"
    if row.latest and row.latest_at_least:
        return f"{row.latest} or later"
    return row.latest or "Unknown"


def cves_label(row: VersionRow) -> str:
    """Every matched CVE, worst first. A failed lookup never reads as "None known"."""
    ordered = sorted(
        row.cves, key=lambda c: (-(c.cvss if c.cvss is not None else -1), not c.kev, c.cve_id)
    )
    listed = ", ".join(c.cve_id for c in ordered)
    if row.cve_lookup == "failed":
        return "CVEs not checked"
    if row.cve_lookup == "partial":
        return f"{listed} (not every CPE checked)" if listed else "CVEs not checked"
    return listed or "None known"


def markdown_table(rows: list[VersionRow], eol: bool = False) -> str:
    """The report table for a version finding: one row per affected host:port, built from
    the rows themselves, not from Observed. eol: an EOL finding, which names the end-of-life
    component and its version."""
    return markdown.table(
        MARKDOWN_COLUMNS,
        [
            [
                host_label(r.target),
                (r.eol_software if eol and r.eol_software else None) or r.product or r.service,
                (r.eol_version if eol and r.eol_version else None) or r.version or "Unknown",
                latest_label(r, eol),
                cves_label(r),
            ]
            for r in rows
        ],
    )


def version_level(cves: list[VersionCve]) -> tuple[Status, str]:
    """Level from the worst CVSS score among these CVEs, and the Rating line saying so.

    MANUAL CHECK when none has a score: the match is version-based, so nothing is confirmed."""
    scored = [c for c in cves if c.cvss is not None]
    if not scored:
        return Status.MANUAL_CHECK, (
            "Rating: NVD has no CVSS score for these CVEs, raised here as MANUAL CHECK."
        )
    top = max(scored, key=lambda c: c.cvss)
    level = cvss_level(top.cvss)
    kev = ", CISA KEV" if top.kev else ""
    return level, (
        f"Rating: NVD CVSS {top.cvss_label} for {top.cve_id}{kev}, raised here as {level.name}."
    )


def _na(title: str, reason: str, hosts: list[str] | None = None) -> Finding:
    return Finding(
        prefix="VER",
        check="intelligence",
        title=title,
        status=Status.NOT_ASSESSED,
        hosts=hosts or [],
        observed=f"Not assessed: {reason}",
        why_it_matters="Version intelligence from this source is missing from the results.",
    )


class VersionIntel:
    def __init__(
        self,
        sources: Sources,
        progress: Callable[[str], None] | None = None,
        max_shown: int = 10,
    ) -> None:
        self.sources = sources
        self.progress = progress or (lambda _text: None)
        self.max_shown = max_shown

    async def run(self, result: ScanResult) -> IntelResult:
        out = IntelResult()
        targets: list[tuple[str, Port, list[str]]] = []
        no_version: list[str] = []
        for host in result.live_hosts():
            for port in sorted(host.ports, key=lambda p: (p.protocol, p.portid)):
                if port.state != "open":
                    continue
                cpes = versioned_cpes(port)
                target = f"{host.address}:{port.portid}" + (
                    "/udp" if port.protocol == "udp" else ""
                )
                if cpes:
                    targets.append((target, port, cpes))
                else:
                    no_version.append(target)
        if no_version:
            out.findings.append(
                _na("CVE check", "CVE check not possible: no version detected", no_version)
            )
        if not targets:
            return out

        nvd = await self._nvd([c for _, _, cpes in targets for c in cpes])
        lookups = nvd.results
        all_cves = sorted({c.cve_id for r in lookups.values() for c in r.cves})
        kev = self._load(out, "CISA KEV", KEV, self.sources.kev)
        if kev and kev.stale:
            out.notes.append("CISA KEV feed did not answer: a cached copy was used.")
        epss: dict[str, float] = {}
        if all_cves:
            try:
                epss = await asyncio.to_thread(self.sources.epss, all_cves)
            except FetchError as exc:
                out.missing.append(EPSS)
                out.findings.append(_na("EPSS", f"FIRST EPSS API not reachable ({exc})"))
        exploits = await self._exploits(all_cves, targets, out)
        msf = None
        if self.sources.metasploit is None:
            out.missing.append(MSF)
            out.findings.append(
                _na("Metasploit", f"module metadata not found ({metasploit.INSTALL})")
            )
        else:
            msf = self._load(out, "Metasploit", MSF, self.sources.metasploit)
        eol = self._load(out, "End of life", EOL, self.sources.eol)
        if eol and getattr(eol, "stale", False):
            out.notes.append("endoflife.date did not answer: a cached copy of its list was used.")

        latest_failed: list[tuple[VersionRow, Latest]] = []
        for target, port, cpes in targets:
            row = VersionRow(
                target=target,
                service=short_label(port),
                cpes=cpes,
                product=port.service.product if port.service else None,
                version=port.service.version if port.service else None,
            )
            row.unchecked = list(out.missing)
            failed = [c for c in cpes if c in nvd.failed]
            if failed:
                row.cve_lookup = "failed" if len(failed) == len(cpes) else "partial"
                for cpe in failed:
                    note = f"CVEs not checked for {cpe}: {nvd.failed[cpe]}"
                    if len(cpes) == 1:
                        note = f"CVEs not checked: {nvd.failed[cpe]}"
                    row.notes.append(note)
            seen: set[str] = set()
            for cpe in cpes:
                lookup = lookups.get(cpe)
                if lookup is None:
                    continue
                if lookup.cached:
                    note = f"CVEs from the cache saved {lookup.cached}: {nvd.cached[cpe]}"
                    if note not in row.notes:
                        row.notes.append(note)
                # A vendor note only helps if the mapped CPE was not one nmap reported anyway.
                if lookup.note and lookup.queried not in cpes and lookup.note not in row.notes:
                    row.notes.append(lookup.note)
                for cve in lookup.cves:
                    if cve.cve_id in seen:
                        continue
                    seen.add(cve.cve_id)
                    row.cves.append(
                        VersionCve(
                            cve_id=cve.cve_id,
                            cvss=cve.cvss,
                            cvss_label=cve.cvss_label,
                            kev=bool(kev and kev.get(cve.cve_id)),
                            epss=epss.get(cve.cve_id),
                            exploits=[
                                f"{e.edb_id} {e.title}" for e in exploits[0].get(cve.cve_id, [])
                            ],
                            metasploit=msf.modules(cve.cve_id) if msf else [],
                        )
                    )
            if eol:
                self._end_of_life(row, cpes, lookups, eol)
            self._latest(row, cpes, lookups, eol, latest_failed)
            confirmed = {e.split(" ", 1)[0] for c in row.cves for e in c.exploits}
            row.possible_exploits = [
                f"{e.edb_id} {e.title}"
                for e in exploits[1].get(target, [])
                if e.edb_id not in confirmed
            ]
            hint = distro_hint(port)
            if hint:
                row.notes.append(f"distro build ({hint}): fixes are often backported")
            if row.cve_lookup == "failed" and row.possible_exploits:
                row.notes.append(
                    f"{OFFLINE}: {len(row.possible_exploits)} title matches for the product "
                    "and version, no CVSS scores"
                )
            row.cves.sort(
                key=lambda c: (not c.kev, not c.metasploit, -(c.epss or 0), -(c.cvss or 0))
            )
            if row.cves or row.eol or row.possible_exploits or not row.cves_checked:
                out.rows.append(row)
        nvd_na = self._nvd_not_assessed(out.rows, len(targets))
        if nvd_na:
            out.findings.append(nvd_na)
        if latest_failed:
            out.findings.append(self._latest_not_assessed(latest_failed))
        out.findings += self._findings(out.rows)
        terms = {
            target: exploitdb.search_terms(port.service.product, port.service.version)
            for target, port, _cpes in targets
            if port.service and port.service.product and port.service.version
        }
        out.findings += self._offline_findings(out.rows, exploits[1], terms)
        return out

    def _end_of_life(
        self, row: VersionRow, cpes: list[str], lookups: dict[str, CpeResult], eol: EolIndex
    ) -> None:
        """End of life for each CPE: nmap's, then the vendor NVD mapped it to (nmap reports
        Redis as redislabs:redis, endoflife.date lists redis:redis). Only the first CPE, the
        port's own product, makes the row Unsupported; a component that is end of life (PHP
        on Apache httpd) still gets its EOL finding, naming the component."""
        for index, cpe in enumerate(cpes):
            if row.eol is not None:
                return
            version = cpe_version(cpe) or ""
            mapped = lookups.get(cpe)
            for candidate in dict.fromkeys([cpe, mapped.queried if mapped else cpe]):
                status = eol.check(candidate, version, self.sources.today)
                if not status:
                    continue
                if status.is_eol:
                    ended = status.eol_from or "(date unknown)"
                    row.eol = f"{status.label} {status.cycle} ended {ended} ({status.link})"
                    row.eol_software = status.label if index else (row.product or status.label)
                    row.eol_version = version
                    row.eol_latest = status.product_latest
                    if index == 0:
                        row.unsupported = True
                break

    def _latest(
        self,
        row: VersionRow,
        cpes: list[str],
        lookups: dict[str, CpeResult],
        eol: EolIndex | None,
        failed: list[tuple[VersionRow, Latest]],
    ) -> None:
        """The port's own product's latest release, from the source that publishes it."""
        primary = cpes[0]
        mapped = lookups.get(primary)
        candidates = list(dict.fromkeys([primary, *([mapped.queried] if mapped else [])]))
        if self.sources.latest is not None:
            found = self.sources.latest.lookup(candidates, eol)
        elif eol is not None:
            hit = next((h for h in (eol.latest_for(c) for c in candidates) if h), None)
            found = Latest(hit[1], hit[2], "endoflife.date", default=True) if hit else Latest(None)
        else:
            found = Latest(None, source="endoflife.date", default=True, error="did not answer")
        row.latest = found.version
        row.latest_at_least = found.at_least
        row.successor = found.successor
        row.latest_cell = found.cell()
        row.outdated = outdated(row.version or cpe_version(primary), found)
        if found.error:
            failed.append((row, found))

    def _latest_not_assessed(self, failed: list[tuple[VersionRow, Latest]]) -> Finding:
        """One NOT ASSESSED finding for every service whose latest-release source did not
        answer: latest stays Unknown, never an older or guessed value."""
        lines = [f"Not assessed: the latest release could not be read for {len(failed)} services"]
        lines += [
            f"{row.target}: {row.service}: {latest.source}: {latest.error}"
            for row, latest in failed
        ]
        return Finding(
            prefix="VER",
            check="intelligence",
            title="Latest versions",
            status=Status.NOT_ASSESSED,
            hosts=[row.target for row, _ in failed],
            observed="\n".join(lines),
            why_it_matters="Whether a newer release exists is unknown for these services, not "
            "ruled out. Run the scan or import again when the source answers.",
        )

    def _load(self, out: IntelResult, title: str, source: str, loader: Callable):
        try:
            return loader()
        except (FetchError, OSError, ValueError) as exc:
            out.missing.append(source)
            out.findings.append(_na(title, f"could not load ({exc})"))
            return None

    async def _nvd(self, cpes: list[str]) -> NvdOutcome:
        """Look up every CPE. When NVD does not answer for one, use a saved answer of any
        age; with none, that CPE is failed and its CVEs are unknown, never zero."""
        outcome = NvdOutcome()
        unique = list(dict.fromkeys(cpes))
        offline: str | None = None
        for index, cpe in enumerate(unique, start=1):
            self.progress(f"NVD lookup {index}/{len(unique)}")
            reason = offline
            if offline is None:
                try:
                    outcome.results[cpe] = await asyncio.to_thread(self.sources.nvd.lookup, cpe)
                    continue
                except FetchError as exc:
                    reason = f"NVD lookup failed ({exc})"
                    if exc.status is None:
                        # Network-level failure: stop asking NVD instead of waiting on every
                        # CPE, but still use saved answers for the rest.
                        offline = reason = f"NVD not reachable ({exc})"
            try:
                cached = await asyncio.to_thread(self.sources.nvd.lookup, cpe, cache_only=True)
            except FetchError:
                outcome.failed[cpe] = reason or "NVD did not answer"
                continue
            outcome.results[cpe] = cached
            outcome.cached[cpe] = reason or "NVD did not answer"
        return outcome

    def _nvd_not_assessed(self, rows: list[VersionRow], total: int) -> Finding | None:
        """One NOT ASSESSED finding for every service NVD did not answer for, saying which
        fell back to searchsploit's local copy and which could not be checked at all."""
        failed = [r for r in rows if not r.cves_checked]
        if not failed:
            return None
        lines = [
            "Not assessed: NVD did not answer for "
            f"{len(failed)} of {total} services with a version"
        ]
        for row in failed:
            reasons = "; ".join(
                n.split(": ", 1)[1] for n in row.notes if n.startswith("CVEs not checked")
            )
            if row.cve_lookup == "partial":
                state = "some CPEs not checked"
            elif row.possible_exploits:
                state = f"{OFFLINE} used, {len(row.possible_exploits)} title matches"
            else:
                state = "CVEs not checked"
            lines.append(f"{row.target}: {row.service}: {state}: {reasons}")
        return Finding(
            prefix="VER",
            check="intelligence",
            title="NVD",
            status=Status.NOT_ASSESSED,
            hosts=[r.target for r in failed],
            observed="\n".join(lines),
            markdown=markdown_table(failed),
            why_it_matters="The CVEs for these versions are unknown, not absent: a vulnerable "
            "version can be in this list. Run the scan or import again when NVD answers.",
        )

    async def _exploits(self, cves, targets, out):
        by_cve: dict[str, list[exploitdb.Exploit]] = {}
        by_target: dict[str, list[exploitdb.Exploit]] = {}
        edb = self.sources.exploitdb
        if edb is None:
            out.findings.append(_na("Exploit-DB", f"searchsploit not found ({exploitdb.INSTALL})"))
            return by_cve, by_target
        try:
            for index, cve in enumerate(cves, start=1):
                self.progress(f"Exploit-DB {index}/{len(cves)}")
                found = await edb.by_cve(cve)
                if found:
                    by_cve[cve] = found
            for target, port, _cpes in targets:
                service = port.service
                if service and service.product and service.version:
                    by_target[target] = await edb.by_product(service.product, service.version)
        except SearchsploitError as exc:
            out.missing.append(EDB)
            out.findings.append(_na("Exploit-DB", str(exc)))
        return by_cve, by_target

    def _offline_findings(
        self,
        rows: list[VersionRow],
        by_target: dict[str, list[exploitdb.Exploit]],
        terms: dict[str, list[str]],
    ) -> list[Finding]:
        """MANUAL CHECK for services NVD did not answer for, where searchsploit's local
        Exploit-DB copy has title matches. Title matches carry no CVSS score, so no level
        is made up from them."""
        groups: dict[str, list[VersionRow]] = {}
        for row in rows:
            if row.cve_lookup == "failed" and row.possible_exploits:
                groups.setdefault(row.service, []).append(row)
        findings = []
        for service, group in sorted(groups.items()):
            first = group[0]
            lines = [f"{r.target}: {service}" for r in group]
            matches = by_target.get(first.target, [])
            for exploit in matches[: self.max_shown]:
                cves = [c for c in exploit.codes if c.startswith("CVE-")]
                extra = f" ({', '.join(cves)})" if cves else ""
                lines.append(f"  {OFFLINE}: EDB {exploit.edb_id} {exploit.title}{extra}")
            if len(matches) > self.max_shown:
                lines.append(f"  {OFFLINE}: +{len(matches) - self.max_shown} more")
            lines.append(f"  (CVEs not checked: NVD did not answer; {LABEL})")
            host, _, port = first.target.partition(":")
            udp = "-sU " if port.endswith("/udp") else ""
            port_number = port.split("/")[0]
            search = shlex.join(terms.get(first.target, [service]))
            findings.append(
                Finding(
                    prefix="VER",
                    check="version-intelligence",
                    title=f"{service}: Exploit-DB title matches, CVEs not checked",
                    status=Status.MANUAL_CHECK,
                    hosts=[r.target for r in group],
                    observed="\n".join(lines),
                    markdown=markdown_table(group),
                    why_it_matters="NVD did not answer for this version, so its CVEs were not "
                    "checked. searchsploit's local Exploit-DB copy lists exploits whose titles "
                    "match the product and version. Title matches are often for other versions "
                    "and carry no CVSS score.\nRating: searchsploit (offline) has no CVSS score, "
                    "raised here as MANUAL CHECK.",
                    remediation="Confirm whether each exploit applies to the installed version, "
                    "and run the version lookups again when NVD answers.",
                    reproduce=[
                        f"nmap -Pn -sV {udp}-p {port_number} {host}",
                        f"searchsploit {search}",
                    ],
                    manual_steps=[
                        "Read each listed exploit and check whether the installed version and "
                        "configuration are affected.",
                        "Run portgoblin again when NVD answers to get the CVE list and levels.",
                    ],
                )
            )
        return findings

    def _findings(self, rows: list[VersionRow]) -> list[Finding]:
        findings: list[Finding] = []
        highlighted = [r for r in rows if r.kev_count or r.metasploit_count]
        groups: dict[str, list[VersionRow]] = {}
        for row in highlighted:
            groups.setdefault(row.service, []).append(row)
        for service, group in sorted(groups.items()):
            first = group[0]
            key_cves = [c for c in first.cves if c.kev or c.metasploit]
            lines = [f"{r.target}: {service}" for r in group]
            for cve in key_cves[: self.max_shown]:
                parts = [cve.cve_id, f"CVSS {cve.cvss_label}"]
                if cve.kev:
                    parts.append("CISA KEV")
                if cve.epss is not None:
                    parts.append(f"EPSS {cve.epss:.2f}")
                if cve.metasploit:
                    parts.append("Metasploit " + ", ".join(cve.metasploit))
                if cve.exploits:
                    parts.append(
                        "Exploit-DB " + ", ".join(e.split(" ", 1)[0] for e in cve.exploits)
                    )
                lines.append("  " + "; ".join(parts))
            lines.append(f"  ({LABEL})")
            tags = []
            if any(r.kev_count for r in group):
                tags.append("KEV-listed CVE")
            if any(r.metasploit_count for r in group):
                tags.append("Metasploit module")
            host, _, port = first.target.partition(":")
            port_number = port.split("/")[0]
            udp = "-sU " if port.endswith("/udp") else ""
            level, rating = version_level(key_cves)
            findings.append(
                Finding(
                    prefix="VER",
                    check="version-intelligence",
                    title=f"{service}: {' and '.join(tags)}",
                    status=level,
                    hosts=[r.target for r in group],
                    observed="\n".join(lines),
                    markdown=markdown_table(group),
                    why_it_matters="The reported version matches a CVE that CISA lists as "
                    "exploited in the wild or that has a Metasploit module. The match is by "
                    "version only and unconfirmed: confirm the version and patch level before "
                    f"reporting it.\n{rating}",
                    remediation="Upgrade to a fixed version, after confirming the installed "
                    "version and patch level.",
                    reproduce=[
                        f"nmap -Pn -sV {udp}-p {port_number} {host}",
                        f"searchsploit --cve {key_cves[0].cve_id}",
                    ],
                    manual_steps=[
                        "Confirm the exact version and patch level on the host (package manager "
                        "or vendor build): distros often backport fixes without changing the "
                        "version string.",
                    ],
                    references=[
                        f"https://nvd.nist.gov/vuln/detail/{c.cve_id}" for c in key_cves[:3]
                    ],
                )
            )
        eol_groups: dict[str, list[VersionRow]] = {}
        for row in rows:
            if row.eol:
                eol_groups.setdefault(row.eol, []).append(row)
        for eol, group in sorted(eol_groups.items()):
            host, _, port = group[0].target.partition(":")
            findings.append(
                Finding(
                    prefix="EOL",
                    check="end-of-life",
                    title=f"End-of-life software: {eol.split(' (')[0]}",
                    status=Status.MEDIUM,
                    hosts=[r.target for r in group],
                    observed="\n".join(f"{r.target}: {r.service}" for r in group)
                    + f"\n  ({LABEL})",
                    markdown=markdown_table(group, eol=True),
                    why_it_matters="Upstream no longer ships security fixes for this release, "
                    "unless a vendor or distro provides extended support. The release is "
                    "worked out from the version nmap reported, so confirm it on the host.",
                    remediation="Upgrade to a supported release, or confirm the vendor or distro "
                    "still supports this build.",
                    reproduce=[f"nmap -Pn -sV -p {port.split('/')[0]} {host}"],
                    manual_steps=[
                        "Check whether the OS vendor supports this package version (for example "
                        "Ubuntu ESM or RHEL) before reporting it as unsupported."
                    ],
                    references=[eol.rsplit("(", 1)[-1].rstrip(")")],
                )
            )
        return findings
