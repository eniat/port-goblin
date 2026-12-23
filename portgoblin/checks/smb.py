"""SMB: signing, SMBv1, and null or guest share listing."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from portgoblin.checks.base import (
    CheckContext,
    DirectCheck,
    Problem,
    ScriptCheck,
    ScriptResults,
    finding,
    grouped_finding,
    hp,
    nmap_repro,
    nsedoc,
)
from portgoblin.core.models import Finding, Host, Port, Status

SMB_PORTS = (445, 139)


def _smb_port(port: Port) -> bool:
    name = port.service.name if port.service and port.service.name else ""
    return port.portid in SMB_PORTS or name in ("microsoft-ds", "netbios-ssn")


def _primary(ports: list[Port]) -> Port:
    """SMB results are per host: report them against 445 if open, else the first port."""
    return next((p for p in ports if p.portid == 445), ports[0])


RELAY = (
    "Without required signing, NTLM authentication to this host can be relayed by an attacker "
    "on the network."
)
SIGNING_FIX = (
    "Require SMB signing (Group Policy: Microsoft network server: Digitally sign communications "
    "(always); Samba: server signing = mandatory)."
)


def signing_problems(smb2: str, smb1: str) -> list[Problem]:
    """Each SMB signing setting that allows relaying, from smb2-security-mode and
    smb-security-mode output. All are MEDIUM: the relay risk is the same."""
    problems: list[Problem] = []
    for line in (line.strip() for line in smb2.splitlines()):
        if line.startswith("Message signing enabled but not required"):
            problems.append(
                Problem(
                    Status.MEDIUM, "SMB signing not required", f"SMBv2+: {line}", RELAY, SIGNING_FIX
                )
            )
        elif line.startswith("Message signing is disabled"):
            problems.append(
                Problem(
                    Status.MEDIUM, "SMB signing disabled", f"SMBv2+: {line}", RELAY, SIGNING_FIX
                )
            )
    match = re.search(r"message_signing:\s*(\w+)", smb1)
    if match and match.group(1) == "disabled":
        problems.append(
            Problem(
                Status.MEDIUM,
                "SMBv1 signing disabled",
                "SMBv1: message_signing disabled",
                RELAY,
                SIGNING_FIX,
            )
        )
    elif match and match.group(1) == "supported":
        problems.append(
            Problem(
                Status.MEDIUM,
                "SMBv1 signing not required",
                "SMBv1: message_signing supported (not required)",
                RELAY,
                SIGNING_FIX,
            )
        )
    return problems


class SmbSigning(ScriptCheck):
    check_id = "smb-signing"
    prefix = "SMB"
    name = "SMB signing"
    scripts = ("smb2-security-mode", "smb-security-mode")

    def matches(self, port: Port) -> bool:
        return _smb_port(port)

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        smb2 = results.host_output("smb2-security-mode") or ""
        smb1 = results.host_output("smb-security-mode") or ""
        port = _primary(ports)
        target = hp(host, port)
        repro = [nmap_repro(host, [port], ("smb2-security-mode",))]
        problems = signing_problems(smb2, smb1)
        if any(p.title.startswith("SMBv1") for p in problems):
            repro.append(nmap_repro(host, [port], ("smb-security-mode",)))
        if problems:
            return [
                grouped_finding(
                    self.prefix,
                    self.check_id,
                    target,
                    problems,
                    "SMB signing weaknesses",
                    repro + [f"netexec smb {host.address}  (shows signing:False)"],
                    refs=[nsedoc("smb2-security-mode")],
                )
            ]
        match = re.search(r"message_signing:\s*(\w+)", smb1)
        if "required" in smb2 or (match and match.group(1) == "required"):
            return [
                finding(
                    "SMB",
                    self.check_id,
                    "SMB signing weaknesses",
                    Status.OK,
                    [target],
                    "SMB signing is required.",
                    reproduce=repro,
                )
            ]
        if set(self.scripts) & results.ran:
            return [self.not_assessed(host, [port], "no SMB security mode was returned")]
        return []


def _last_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines[-1] if lines else text.strip()


class SmbV1(ScriptCheck):
    check_id = "smb-v1"
    prefix = "SMB"
    name = "SMBv1"
    scripts = ("smb-protocols",)

    def matches(self, port: Port) -> bool:
        return _smb_port(port)

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        output = results.host_output("smb-protocols")
        port = _primary(ports)
        target = hp(host, port)
        repro = [nmap_repro(host, [port], self.scripts)]
        if not output:
            if "smb-protocols" in results.ran:
                return [self.not_assessed(host, [port], "smb-protocols returned nothing")]
            return []
        dialects = [
            line.split("[", 1)[0].strip()
            for line in output.splitlines()
            if line.strip() and not line.strip().startswith("dialects")
        ]
        if "SMBv1" in output or "NT LM 0.12" in output:
            return [
                finding(
                    "SMB",
                    self.check_id,
                    "SMBv1 enabled",
                    Status.MEDIUM,
                    [target],
                    "SMBv1 lacks the protections of later versions and was the protocol used by "
                    "worms such as WannaCry.",
                    observed=f"{target}: dialects {', '.join(dialects)}",
                    fix="Disable SMBv1 (Windows: Set-SmbServerConfiguration "
                    "-EnableSMB1Protocol $false; Samba: server min protocol = SMB2_10).",
                    reproduce=repro,
                    refs=[nsedoc("smb-protocols")],
                )
            ]
        return [
            finding(
                "SMB",
                self.check_id,
                "SMBv1 enabled",
                Status.OK,
                [target],
                "SMBv1 was not offered.",
                observed=f"{target}: dialects {', '.join(dialects)}",
                reproduce=repro,
            )
        ]


# netexec and smbclient output parsing

NXC_PREFIX = re.compile(r"^SMB\s+\S+\s+\d+\s+\S+\s+(.*)$")


def _nxc_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        match = NXC_PREFIX.match(raw.rstrip())
        if match:
            lines.append(match.group(1))
    return lines


def parse_netexec(text: str) -> tuple[bool | None, list[tuple[str, str]], str | None]:
    """(authenticated, [(share, permissions)], error) from `netexec smb --shares` output.

    The share table is read by the column positions of its header, which copes with
    builds that have or lack the Type column.
    """
    lines = _nxc_lines(text)
    authenticated: bool | None = None
    error = None
    shares: list[tuple[str, str]] = []
    header_index = None
    for index, line in enumerate(lines):
        if line.startswith("[+]"):
            authenticated = True
        elif line.startswith("[-]"):
            if "Error enumerating shares" in line:
                error = line[3:].strip()
            else:
                authenticated = False
                error = line[3:].strip()
        if line.startswith("Share") and "Permissions" in line:
            header_index = index
    if header_index is not None:
        header = lines[header_index]
        perm_start = header.index("Permissions")
        type_start = header.find("Type")
        remark_start = header.find("Remark")
        perm_end = type_start if type_start > perm_start else remark_start
        for line in lines[header_index + 2 :]:
            if line.startswith("[") or not line.strip():
                break
            name = line[:perm_start].strip()
            perms = line[perm_start:perm_end].strip() if perm_end > 0 else line[perm_start:].strip()
            if name:
                shares.append((name, perms))
    return authenticated, shares, error


def parse_smbclient(text: str) -> tuple[bool, list[str], str | None]:
    """(listed, [share names], error) from `smbclient -L -g` output."""
    shares = []
    for line in text.splitlines():
        parts = line.split("|")
        if len(parts) >= 2 and parts[0] in ("Disk", "IPC", "Printer"):
            shares.append(parts[1])
    error = None
    match = re.search(r"(NT_STATUS_[A-Z_]+)", text)
    if match:
        error = match.group(1)
    return bool(shares), shares, error


ACCESS_FIX = (
    "Disable null and guest access (Windows: RestrictAnonymous and the Guest account; Samba: "
    "restrict anonymous = 2, map to guest = never)."
)


@dataclass
class Session:
    """What one null or guest session gave."""

    label: str  # "null" or "guest"
    accepted: bool
    shares: list[str]  # as shown: "Public (READ)"
    error: str | None
    reproduce: str
    readable: list[str] = field(default_factory=list)  # shares it can read or write

    @property
    def result(self) -> str:
        if self.accepted and self.shares:
            return ", ".join(self.shares)
        if self.accepted:
            return "accepted, share listing refused" + (f" ({self.error})" if self.error else "")
        return "refused" + (f" ({self.error})" if self.error else "")


def _both(sessions: list[Session]) -> str:
    names = " and ".join(s.label for s in sessions)
    return f"{names} session" + ("s" if len(sessions) > 1 else "")


class SmbNullGuest(DirectCheck):
    """One null and one guest attempt per host, share names only. No password guessing."""

    check_id = "smb-null-guest"
    prefix = "SMB"
    name = "SMB null and guest session"

    def matches(self, port: Port) -> bool:
        return port.portid == 445

    async def run(self, ctx: CheckContext, host: Host, ports: list[Port]) -> list[Finding]:
        port = _primary(ports)
        netexec = ctx.tool("netexec") or ctx.tool("nxc")
        smbclient = ctx.tool("smbclient")
        if netexec and ctx.netexec_safe(netexec):
            return await self._netexec(ctx, host, port, netexec)
        if smbclient:
            return await self._smbclient(ctx, host, port, smbclient)
        reason = "netexec not found (sudo apt install netexec)"
        if netexec:
            reason = "this netexec build may write to shares, and smbclient is not installed"
        return [
            self.not_assessed(
                host, [port], reason + "; smbclient not found (sudo apt install smbclient)"
            )
        ]

    async def _netexec(self, ctx: CheckContext, host: Host, port: Port, tool: str) -> list[Finding]:
        out: list[Finding] = []
        sessions: list[Session] = []
        target = hp(host, port)
        for label, user in (("null", ""), ("guest", "guest")):
            cmd = [tool, "smb", host.address, "-u", user, "-p", "", "--shares"]
            result = await ctx.run_tool(self.check_id, target, cmd)
            repro = shlex.join(["netexec", "smb", host.address, "-u", user, "-p", "", "--shares"])
            if result.timed_out or result.returncode is None:
                out.append(
                    self.not_assessed(host, [port], f"netexec {label} session timed out or failed")
                )
                continue
            authenticated, shares, error = parse_netexec(result.stdout)
            if authenticated is None:
                out.append(self.not_assessed(host, [port], "could not parse netexec output"))
                continue
            readable = [
                name
                for name, perms in shares
                if name.upper() != "IPC$" and ("READ" in perms or "WRITE" in perms)
            ]
            listed = [f"{name} ({perms or 'no access'})" for name, perms in shares]
            sessions.append(Session(label, authenticated, listed, error, repro, readable))
        return self._results(target, sessions) + out

    async def _smbclient(
        self, ctx: CheckContext, host: Host, port: Port, tool: str
    ) -> list[Finding]:
        out: list[Finding] = []
        sessions: list[Session] = []
        target = hp(host, port)
        attempts = (
            ("null", [tool, "-N", "-L", f"//{host.address}", "-g"]),
            ("guest", [tool, "-L", f"//{host.address}", "-U", "guest%", "-g"]),
        )
        for label, cmd in attempts:
            result = await ctx.run_tool(self.check_id, target, cmd)
            repro = shlex.join(cmd).replace(tool, "smbclient", 1)
            if result.timed_out or result.returncode is None:
                out.append(
                    self.not_assessed(
                        host, [port], f"smbclient {label} session timed out or failed"
                    )
                )
                continue
            listed, shares, error = parse_smbclient(result.stdout + result.stderr)
            accepted = listed or "Anonymous login successful" in result.stdout
            sessions.append(Session(label, accepted, shares if listed else [], error, repro))
        return self._results(target, sessions) + out

    def _results(self, target: str, sessions: list[Session]) -> list[Finding]:
        """One result for both sessions, with a line for each."""
        if not sessions:
            return []
        listed = [s for s in sessions if s.accepted and s.shares]
        only_accepted = [s for s in sessions if s.accepted and not s.shares]
        title, level, fix = "SMB shares listed without a password", Status.OK, None
        whys = []
        if listed:
            level, fix = Status.MEDIUM, ACCESS_FIX
            whys.append(
                "Anyone can list the shares without a password, which helps an attacker map the "
                "host and find readable data."
            )
        elif only_accepted:
            title, level, fix = "SMB null or guest session accepted", Status.LOW, ACCESS_FIX
        if only_accepted:
            whys.append(
                "A session was accepted but share listing was refused. Other RPC enumeration "
                "(users, groups) may still work over it."
            )
        by_access: dict[str, list[Session]] = {}
        for session in listed:
            if session.readable:
                by_access.setdefault(", ".join(session.readable), []).append(session)
        for names, group in by_access.items():
            level = Status.HIGH
            whys.append(
                f"Raised to HIGH because netexec reports READ or WRITE access on {names} for "
                f"the {_both(group)}."
            )
        if level is Status.OK:
            whys.append(f"The {_both(sessions)} {'were' if len(sessions) > 1 else 'was'} refused.")
        return [
            finding(
                self.prefix,
                self.check_id,
                title,
                level,
                [target],
                "\n".join(whys),
                observed="\n".join(f"{target}: {s.label} session: {s.result}" for s in sessions),
                fix=fix,
                reproduce=[s.reproduce for s in sessions],
            )
        ]
