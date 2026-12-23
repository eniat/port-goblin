"""Groups findings across hosts, numbers them and sorts them into the report sections."""

from __future__ import annotations

from dataclasses import dataclass, field

from portgoblin.core.models import (
    ORDER,
    SEVERITIES,
    Finding,
    Status,
    assign_ids,
    group_findings,
    worst,
)


@dataclass
class Sections:
    quick_wins: list[Finding] = field(default_factory=list)  # CRITICAL to INFO, then manual
    observations: list[Finding] = field(default_factory=list)
    passed: list[Finding] = field(default_factory=list)
    not_assessed: list[Finding] = field(default_factory=list)
    all: list[Finding] = field(default_factory=list)

    def counts(self) -> dict[Status, int]:
        counts: dict[Status, int] = {}
        for finding in self.all:
            counts[finding.status] = counts.get(finding.status, 0) + 1
        return counts


def _ordered(findings: list[Finding]) -> list[Finding]:
    """Worst first; within a level, by ID (prefix, then number)."""
    return sorted(findings, key=lambda f: (ORDER.index(f.status), f.finding_id))


def sections(findings: list[Finding]) -> Sections:
    grouped = assign_ids(group_findings(findings))
    result = Sections(all=grouped)
    shown = (*SEVERITIES, Status.MANUAL_CHECK)
    result.quick_wins = _ordered([f for f in grouped if f.status in shown])
    result.observations = _ordered([f for f in grouped if f.status is Status.OBSERVATION])
    result.passed = _ordered([f for f in grouped if f.status is Status.OK])
    result.not_assessed = _ordered([f for f in grouped if f.status is Status.NOT_ASSESSED])
    return result


def host_counts(findings: list[Finding]) -> dict[str, dict[Status, int]]:
    """Per host address, how many findings of each status list it (once per finding, at the
    worst level it has there)."""
    counts: dict[str, dict[Status, int]] = {}
    for finding in findings:
        levels: dict[str, list[Status]] = {}
        for target in finding.hosts:
            level = finding.levels.get(target, finding.status)
            levels.setdefault(target.split(":", 1)[0], []).append(level)
        for address, found in levels.items():
            per_host = counts.setdefault(address, {})
            per_host[worst(found)] = per_host.get(worst(found), 0) + 1
    return counts
