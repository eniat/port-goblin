"""--compare: what changed since an earlier scan, from the JSON that scan wrote.

Findings match on host, port and check key, never on the finding ID: IDs are numbered per run.
Nothing is called fixed or closed without an answer this time. A host or port that was not
scanned or did not answer, and a check that did not run, is "not checked"."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from pydantic import BaseModel, Field, ValidationError

from portgoblin.analysis.renamed import SAME_CAUSE, renamed
from portgoblin.analysis.versions import EOL, EPSS
from portgoblin.core.models import (
    ORDER,
    Comparison,
    FindingChange,
    PortChange,
    Report,
    Status,
    ip_sort_key,
)

NEW, CLOSED, CHANGED = "new", "closed", "changed"
FIXED, PRESENT, NOT_CHECKED = "fixed", "still present", "not checked"
PORT_CHANGES = (NEW, CLOSED, CHANGED, NOT_CHECKED)
FINDING_CHANGES = (NEW, FIXED, PRESENT, NOT_CHECKED)
MAX_BYTES = 512 * 1024 * 1024
# Findings made from the scan results alone, not by a follow-up check.
DERIVED = ("EXPOSE", "SCOPE", "EDGE")
INTEL = ("VER", "EOL")


class CompareError(ValueError):
    pass


class _Service(BaseModel):
    name: str | None = None
    product: str | None = None
    version: str | None = None

    @property
    def label(self) -> str:
        return " ".join(p for p in (self.product, self.version) if p) or self.name or "unknown"


class _Port(BaseModel):
    protocol: str
    portid: int
    state: str
    service: _Service = Field(default_factory=_Service)


class _Finding(BaseModel):
    finding_id: str | None = None
    title: str
    status: Status
    observed: str | None = None
    check: str
    prefix: str
    port: int | None = None
    protocol: str | None = None


class _Module(BaseModel):
    findings: list[_Finding] = Field(default_factory=list)


class _Target(BaseModel):
    host: str
    ports: list[_Port] = Field(default_factory=list)
    modules: list[_Module] = Field(default_factory=list)

    @property
    def findings(self) -> list[_Finding]:
        return [f for module in self.modules for f in module.findings]


class Earlier(BaseModel):
    """What --compare reads from a PortGoblin JSON file. 0.1.3 and older have no options."""

    tool: str
    version: str | None = None
    generated: str | None = None
    mode: str | None = None
    scope: list[str] = Field(default_factory=list)
    options: dict[str, bool | int | None] | None = None
    targets: list[_Target] = Field(default_factory=list)


def load(path: Path) -> Earlier:
    try:
        if path.stat().st_size > MAX_BYTES:
            raise CompareError(f"{path} is too large")
        earlier = Earlier.model_validate(json.loads(path.read_text(encoding="utf-8")))
    except OSError as exc:
        raise CompareError(f"Could not read {path}: {exc.strerror}") from exc
    except (ValueError, ValidationError) as exc:
        raise CompareError(f"{path} is not a JSON file written by PortGoblin --json") from exc
    if earlier.tool != "PortGoblin":
        raise CompareError(f"{path} was written by {earlier.tool}, not PortGoblin")
    return earlier


# Versions with the same checks: 0.1.5 only renamed and joined what 0.1.4 raises.
SAME_CHECKS = {"0.1.4", "0.1.5"}


def compare(earlier: Earlier, now: Earlier, report: Report, name: str) -> Comparison:
    """now is this run in the same shape, read from its own JSON."""
    out = Comparison(file=name, version=earlier.version, generated=earlier.generated)
    out.warnings = _warnings(earlier, now)
    out.ports = _ports(earlier, now, report)
    out.findings = _findings(earlier, now, report)
    return out


OPTIONS = {
    "tcp": "TCP scan",
    "udp": "UDP scan",
    "top_udp": "top UDP ports",
    "checks": "follow-up checks",
    "intel": "version intelligence",
}


def _shown(value: bool | int | None) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    return "not known" if value is None else str(value)


def _some(items: set[str], limit: int = 5) -> str:
    found = sorted(items, key=ip_sort_key)
    more = f" and {len(found) - limit} more" if len(found) > limit else ""
    return ", ".join(found[:limit]) + more


def _warnings(earlier: Earlier, now: Earlier) -> list[str]:
    out = []
    before, after = set(earlier.scope), set(now.scope)
    if before - after:
        out.append(f"Scopes differ: not in this scan: {_some(before - after)}")
    if after - before:
        out.append(f"Scopes differ: not in the earlier scan: {_some(after - before)}")
    if (earlier.mode or "external") != (now.mode or "external"):
        out.append(f"Options differ: mode was {earlier.mode}, now {now.mode}")
    if earlier.options is None:
        out.append(
            "The earlier file does not say which options it used, so check that both scans "
            "covered the same ports and checks."
        )
    else:
        for key, label in OPTIONS.items():
            was, is_now = earlier.options.get(key), (now.options or {}).get(key)
            if was != is_now:
                out.append(f"Options differ: {label} was {_shown(was)}, now {_shown(is_now)}")
    if earlier.version != now.version and {earlier.version, now.version} <= SAME_CHECKS:
        out.append(
            f"The earlier scan was made by PortGoblin {earlier.version}. Findings that were "
            "renamed or joined since then are matched, and some levels changed."
        )
    elif earlier.version != now.version:
        out.append(
            f"The earlier scan was made by PortGoblin {earlier.version or '(unknown version)'}. "
            "Checks have changed since then, so some findings can show as new or fixed for that "
            "reason alone."
        )
    return out


PortKey = tuple[str, str, int]  # host, protocol, port


def _open(scan: Earlier) -> dict[PortKey, _Service]:
    return {
        (target.host, port.protocol, port.portid): port.service
        for target in scan.targets
        for port in target.ports
        if port.state == "open"
    }


def _not_answered(report: Report, now: Earlier, key: PortKey) -> str | None:
    """Why a port has no answer this time. None when it did answer, open or closed."""
    host, protocol, portid = key
    if host not in now.scope:
        return "host not in this scan"
    found = report.scan.hosts.get(host)
    if found is None or not (found.is_responsive() or _any_closed(report, host)):
        return "host did not answer"
    state = found.state_of(protocol, portid)
    if state is None:
        return "port not scanned"
    if state in ("open", "closed"):
        return None
    return f"port did not answer ({state})"


def _any_closed(report: Report, address: str) -> bool:
    """A closed port is an answer too, even from a host nmap was told to take as up (-Pn)."""
    host = report.scan.hosts[address]
    states = {p.state for p in host.ports} | {p.state for p in host.unlisted}
    return "closed" in states


def _port_sort(change: PortChange | FindingChange) -> tuple:
    return (ip_sort_key(change.host), change.protocol or "", change.port or 0)


def _ports(earlier: Earlier, now: Earlier, report: Report) -> list[PortChange]:
    before, after = _open(earlier), _open(now)
    out = []
    for key, service in after.items():
        host, protocol, portid = key
        change = PortChange(
            change=NEW, host=host, port=portid, protocol=protocol, after=service.label
        )
        if key in before:
            if before[key].label == service.label:
                continue
            change.change, change.before = CHANGED, before[key].label
        elif host not in earlier.scope:
            change.note = "host not in the earlier scan"
        elif (earlier.options or {}).get(protocol) is False:
            change.note = f"no {protocol.upper()} scan in the earlier run"
        out.append(change)
    for key, service in before.items():
        if key in after:
            continue
        host, protocol, portid = key
        why = _not_answered(report, now, key)
        out.append(
            PortChange(
                change=NOT_CHECKED if why else CLOSED,
                host=host,
                port=portid,
                protocol=protocol,
                before=service.label,
                note=why,
            )
        )
    return sorted(out, key=lambda c: (PORT_CHANGES.index(c.change), _port_sort(c)))


FindingKey = tuple[str, str | None, int | None, str]  # host, protocol, port, check key


def _listed(scan: Earlier) -> dict[FindingKey, list[_Finding]]:
    out: dict[FindingKey, list[_Finding]] = {}
    for target in scan.targets:
        for item in renamed(target.findings):
            if item.status in (Status.OK, Status.NOT_ASSESSED):
                continue
            key = (target.host, item.protocol, item.port, item.check)
            out.setdefault(key, []).append(item)
    return out


def _pairs(
    before: list[_Finding], after: list[_Finding]
) -> tuple[list[tuple[_Finding, _Finding]], list[_Finding], list[_Finding]]:
    """(matched, only before, only after). The check key alone decides when it raised one
    finding each time. With several, the title has to match too."""
    if len(before) == 1 and len(after) == 1:
        return [(before[0], after[0])], [], []
    matched = []
    gone, left = [], list(after)
    for old in before:
        same = [new for new in left if new.title == old.title]
        # The same title can be raised at two levels: prefer the level it had.
        same.sort(key=lambda new: new.status is not old.status)
        if same:
            left.remove(same[0])
            matched.append((old, same[0]))
        else:
            gone.append(old)
    return matched, gone, left


def _findings(earlier: Earlier, now: Earlier, report: Report) -> list[FindingChange]:
    before, after = _listed(earlier), _listed(now)
    out = []
    added: list[tuple[FindingKey, _Finding]] = []
    lost: list[tuple[FindingKey, _Finding]] = []
    for key in [*after, *(k for k in before if k not in after)]:
        matched, gone, new = _pairs(before.get(key, []), after.get(key, []))
        for old, item in matched:
            note = f"was {_level(old.status)}" if old.status is not item.status else None
            out.append(_change(PRESENT, key, item, note, item.finding_id))
        added += [(key, item) for item in new]
        lost += [(key, item) for item in gone]
    for key, item in added:
        other = next((pair for pair in lost if _same_cause(pair[0], key)), None)
        if other:
            lost.remove(other)
            out.append(_change(PRESENT, key, item, f"was {other[1].title}", item.finding_id))
            continue
        note = None if key[0] in earlier.scope else "host not in the earlier scan"
        out.append(_change(NEW, key, item, note, item.finding_id))
    for key, item in lost:
        why, fixed = _gone(earlier, now, report, key, item)
        out.append(_change(FIXED if fixed else NOT_CHECKED, key, item, why))
    return sorted(
        out,
        key=lambda c: (
            FINDING_CHANGES.index(c.change),
            ORDER.index(c.status),
            c.title,
            _port_sort(c),
        ),
    )


def _same_cause(old: FindingKey, new: FindingKey) -> bool:
    """One port, and two findings that say the same about it."""
    return old[:3] == new[:3] and frozenset({old[3], new[3]}) in SAME_CAUSE


def _level(status: Status) -> str:
    return status.value.replace("_", " ").upper()


def _change(
    change: str,
    key: FindingKey,
    item: _Finding,
    note: str | None = None,
    finding_id: str | None = None,
) -> FindingChange:
    host, protocol, port, check = key
    return FindingChange(
        change=change,
        title=item.title,
        status=item.status,
        check=check,
        host=host,
        port=port,
        protocol=protocol,
        finding_id=finding_id,
        note=note,
    )


def _gone(
    earlier: Earlier, now: Earlier, report: Report, key: FindingKey, item: _Finding
) -> tuple[str | None, bool]:
    """(note, fixed) for a finding that is not in this run."""
    host, protocol, port, check = key
    if port is not None:
        why = _not_answered(report, now, (host, protocol or "tcp", port))
        if why:
            return why, False
        if report.scan.hosts[host].state_of(protocol or "tcp", port) == "closed":
            return "port closed", True
    elif host not in now.scope:
        return "host not in this scan", False
    elif host not in {h.address for h in report.scan.live_hosts()}:
        return "host did not answer", False
    if report.interrupted:
        return "this run was interrupted", False
    why = _not_run(report, now, host, protocol, port, check, item.prefix)
    if why is None and item.prefix in INTEL and port is not None:
        # The same version cannot have been fixed: only what is published about it changed.
        at = (host, protocol or "tcp", port)
        before, after = _open(earlier).get(at), _open(now).get(at)
        if before and after and before.version and before.label == after.label:
            why = "same version, but the CVE or release data changed"
    return why, why is None


def _not_run(
    report: Report,
    now: Earlier,
    host: str,
    protocol: str | None,
    port: int | None,
    check: str,
    prefix: str,
) -> str | None:
    """Why the check behind a finding has no result this time. None when it has one."""
    if prefix in DERIVED and report.mode == "internal":
        return "not part of an internal scan"
    if prefix in INTEL or check.startswith("edge-kev/"):
        if not report.intel_run:
            return "version intelligence did not run"
        missing = [s for s in report.intel_missing if s != EPSS]
        if prefix == "EOL" or check.endswith("/outdated-services"):
            missing = [s for s in missing if s == EOL]
        if missing:
            return f"{', '.join(missing)} did not answer"
    elif prefix not in DERIVED and not report.checks_run:
        return "follow-up checks did not run"
    unknown = next(
        (
            f
            for target in now.targets
            if target.host == host
            for f in target.findings
            if f.status is Status.NOT_ASSESSED
            and f.port in (port, None)
            and (
                f.check.partition("/")[0] == check.partition("/")[0]
                or (prefix in INTEL and f.prefix == "VER")
                or f.check.startswith("follow-up/")
            )
        ),
        None,
    )
    if unknown:
        return (unknown.observed or "not assessed").splitlines()[0].partition("ssessed: ")[2] or (
            "not assessed"
        )
    if prefix in (*DERIVED, *INTEL):
        return None
    label = f"{host}:{port}" + ("/udp" if protocol == "udp" else "") if port else f"{host}:"
    if not any(c == f"{prefix} {label}" or (not port and f" {label}" in c) for c in report.checked):
        return "the check did not run on this port"
    return None


def counts(changes: list[PortChange] | list[FindingChange]) -> Counter[str]:
    return Counter(c.change for c in changes)
