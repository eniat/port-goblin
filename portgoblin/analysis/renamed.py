"""Findings as 0.1.5 names them, from a file an earlier version wrote.

0.1.5 gave each problem one title and joined findings with one cause, which changed titles and
check keys. --compare reads an earlier file through here, so an unchanged host has no new and no
fixed findings."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Protocol, TypeVar

from portgoblin.analysis.external import SAME_AS_EXPOSED
from portgoblin.core.models import Status, bucket, worst


class Item(Protocol):
    title: str
    status: Status
    observed: str | None
    check: str
    prefix: str
    port: int | None
    protocol: str | None


T = TypeVar("T", bound=Item)

SHARES = ("SMB shares listed without a password", "smb-null-guest")
ACCEPTED = ("SMB null or guest session accepted", "smb-null-guest")
LEGACY = ("Legacy SSL or TLS protocols offered", "tls")
SSLV3_CBC = "CBC cipher suites in SSLv3"
IDENTIFIED, NOT_KNOWN = "Edge device identified", "Edge device version not known"

# (prefix, the old title) -> (title, check id) now
TITLES: list[tuple[str, re.Pattern, tuple[str, str]]] = [
    ("TLS", re.compile(r"(SSLv[23]|TLS 1\.[01]) offered"), LEGACY),
    (
        "TLS",
        re.compile(
            r"(Anonymous key exchange|Export|RC4|64-bit block) cipher suites offered"
            rf"|{SSLV3_CBC}|Cipher suites with MD5 integrity offered"
            r"|Key exchange weaker than the certificate offered|No forward secrecy"
            r"|Cipher suites graded [A-F] by nmap offered"
        ),
        ("Weak TLS cipher suites offered", "tls"),
    ),
    (
        "TLS",
        re.compile(r"TLS certificate (key under 2048 bits|signed with (MD5|SHA-1))"),
        ("Weak TLS certificate key or signature", "tls"),
    ),
    ("SSH", re.compile(r"SSH .+ offered"), ("Weak SSH algorithms offered", "ssh-algorithms")),
    (
        "SMB",
        re.compile(r"SMB(v1)? signing (not required|disabled)"),
        ("SMB signing weaknesses", "smb-signing"),
    ),
    ("SMB", re.compile(r"SMB (null|guest) session share listing"), SHARES),
    ("SMB", re.compile(r"SMB (null|guest) session accepted"), ACCEPTED),
    (
        "RDP",
        re.compile(r"RDP discloses host and domain names"),
        ("NTLM discloses host and domain names", "ntlm-info"),
    ),
    ("EOL", re.compile(r"End-of-life software: .+"), ("End-of-life software", "end-of-life")),
]


def slug(title: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")


def check_key(check: str, title: str) -> str:
    return f"{check.replace(' ', '-')}/{slug(title)}"


EXPOSE_CHECK = "external-exposure"
# One thing on a port that two findings can stand for, depending on what ran: a Telnet port is
# "Telnet exposed", or an EXPOSE finding when the check did not raise it.
SAME_CAUSE = {
    frozenset({check_key(EXPOSE_CHECK, exposed), check_key(check, title)})
    for title, (check, _protocol, exposed) in SAME_AS_EXPOSED.items()
} | {frozenset({check_key("edge-device", IDENTIFIED), check_key("edge-kev", NOT_KNOWN)})}


def _devices(item: Item) -> set[str]:
    return {line.partition(": ")[0] for line in (item.observed or "").splitlines()}


def _joined(item: Item, others: list[Item]) -> bool:
    """Whether another finding on the same port now says what this one said."""
    if item.prefix == "TLS" and item.title == SSLV3_CBC:
        return any(o.title in ("SSLv3 offered", LEGACY[0]) for o in others)
    if item.prefix == "SMB" and item.title.endswith("session accepted"):
        return any(o.title.endswith(("session share listing", SHARES[0])) for o in others)
    if item.prefix == "EDGE" and item.title == IDENTIFIED:
        known = {name for o in others if o.title == NOT_KNOWN for name in _devices(o)}
        return bool(known) and _devices(item) <= known
    if item.prefix == "EXPOSE":
        return any(SAME_AS_EXPOSED.get(o.title, ("",))[-1] == item.title for o in others)
    return False


def renamed(findings: Iterable[T]) -> list[T]:
    """One host's findings with the titles and check keys of this version, joined as it joins
    them. Findings that already have them come back as they are."""
    ports: dict[tuple[str | None, int | None], list[T]] = {}
    out: list[T] = []
    for item in findings:
        if bucket(item.status) == "finding":
            ports.setdefault((item.protocol, item.port), []).append(item)
        else:
            out.append(item)
    for items in ports.values():
        kept: dict[tuple[str, str], T] = {}
        for item in items:
            if _joined(item, [o for o in items if o is not item]):
                continue
            for prefix, old, (title, check) in TITLES:
                if item.prefix == prefix and old.fullmatch(item.title):
                    item.title, item.check = title, check_key(check, title)
                    item.prefix = "NTLM" if check == "ntlm-info" else prefix
                    break
            first = kept.setdefault((item.check, item.title), item)
            first.status = worst([first.status, item.status])
        out += kept.values()
    return out
