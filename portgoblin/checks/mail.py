"""Mail services: plain text logins, VRFY and EXPN, and the open relay check to do by hand.

Read from what smtp-commands, imap-capabilities and pop3-capabilities list, which nmap runs by
default. No login is tried and no mail is sent. TLS on these ports is in tls.py."""

from __future__ import annotations

import re

from portgoblin.checks.base import (
    ScriptCheck,
    ScriptResults,
    finding,
    hp,
    is_tls,
    nmap_repro,
    nsedoc,
    service_name,
)
from portgoblin.core.models import Finding, Host, Port, Status

SMTP_AUTH = re.compile(r"\bAUTH[ =]([A-Z0-9 _-]+)")
# imap-capabilities can run the next command's tag into a capability: AUTH=LOGINA0001.
IMAP_AUTH = re.compile(r"\bAUTH=(PLAIN|LOGIN)(?:A\d+)?\b")
POP3_SASL = re.compile(r"\bSASL\(([^)]*)\)")
USER_LOOKUPS = re.compile(r"\b(VRFY|EXPN)\b")


def _is_mail(port: Port, names: tuple[str, ...], ports: tuple[int, ...]) -> bool:
    name = service_name(port)
    return name in names or (port.portid in ports and name in ("", "unknown"))


def _smtp(port: Port) -> bool:
    return _is_mail(port, ("smtp", "submission"), (25, 587))


def smtp_logins(output: str) -> list[str]:
    offered = {word for m in SMTP_AUTH.finditer(output) for word in m.group(1).split()}
    return [f"AUTH {m}" for m in ("PLAIN", "LOGIN") if m in offered]


def imap_logins(output: str) -> list[str]:
    offered = set(IMAP_AUTH.findall(output))
    return [f"AUTH={m}" for m in ("PLAIN", "LOGIN") if m in offered]


def pop3_logins(output: str) -> list[str]:
    offered = {word for m in POP3_SASL.finditer(output) for word in m.group(1).split()}
    found = [f"SASL {m}" for m in ("PLAIN", "LOGIN") if m in offered]
    return (["USER"] if re.search(r"\bUSER\b", output) else []) + found


class _PlainLogin(ScriptCheck):
    """One script lists what the service offers before any STARTTLS."""

    prefix = "MAIL"
    service = ""

    def logins(self, output: str) -> list[str]:
        raise NotImplementedError

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        script = self.scripts[0]
        for port in ports:
            output = results.port_output(port, script)
            if not output:
                if script in results.ran:
                    out.append(self.not_assessed(host, [port], f"{script} returned nothing"))
                continue
            logins = self.logins(output)
            target = hp(host, port)
            repro = [nmap_repro(host, [port], self.scripts)]
            if logins:
                out.append(
                    finding(
                        "MAIL",
                        "mail-login",
                        "Mail login allowed without encryption",
                        Status.MEDIUM,
                        [target],
                        "The server offers these logins before the connection is encrypted, so "
                        "a mail client can send its username and password in clear text.",
                        observed=f"{target}: {self.service} offers {', '.join(logins)} without "
                        "TLS",
                        fix="Offer logins only after STARTTLS (Postfix: smtpd_tls_auth_only = yes; "
                        "Dovecot: disable_plaintext_auth = yes), or only on the TLS ports 465, "
                        "993 and 995.",
                        reproduce=repro,
                        refs=[nsedoc(script)],
                    )
                )
            else:
                out.append(
                    finding(
                        "MAIL",
                        "mail-login",
                        "Mail login allowed without encryption",
                        Status.OK,
                        [target],
                        "No plain text login is offered before STARTTLS.",
                        reproduce=repro,
                    )
                )
        return out


class SmtpPlainLogin(_PlainLogin):
    check_id = "smtp-login"
    name = "SMTP login without encryption"
    scripts = ("smtp-commands",)
    service = "SMTP"

    def matches(self, port: Port) -> bool:
        return _smtp(port) and not is_tls(port)

    def logins(self, output: str) -> list[str]:
        return smtp_logins(output)


class ImapPlainLogin(_PlainLogin):
    check_id = "imap-login"
    name = "IMAP login without encryption"
    scripts = ("imap-capabilities",)
    service = "IMAP"

    def matches(self, port: Port) -> bool:
        return _is_mail(port, ("imap",), (143,)) and not is_tls(port)

    def logins(self, output: str) -> list[str]:
        return imap_logins(output)


class Pop3PlainLogin(_PlainLogin):
    check_id = "pop3-login"
    name = "POP3 login without encryption"
    scripts = ("pop3-capabilities",)
    service = "POP3"

    def matches(self, port: Port) -> bool:
        return _is_mail(port, ("pop3",), (110,)) and not is_tls(port)

    def logins(self, output: str) -> list[str]:
        return pop3_logins(output)


class SmtpUserLookups(ScriptCheck):
    check_id = "smtp-commands"
    prefix = "MAIL"
    name = "SMTP VRFY and EXPN"
    scripts = ("smtp-commands",)

    def matches(self, port: Port) -> bool:
        return _smtp(port) or service_name(port) == "smtps"

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            output = results.port_output(port, "smtp-commands") or ""
            offered = sorted(set(USER_LOOKUPS.findall(output)), reverse=True)
            if not offered:
                continue
            target = hp(host, port)
            out.append(
                finding(
                    "MAIL",
                    self.check_id,
                    "SMTP VRFY or EXPN offered",
                    Status.INFO,
                    [target],
                    "VRFY and EXPN can tell anyone which mailboxes and lists exist. Many servers "
                    "list VRFY but give the same answer for every name, so confirm it by hand.",
                    observed=f"{target}: {', '.join(offered)}",
                    fix="Turn the commands off (Postfix: disable_vrfy_command = yes).",
                    reproduce=[nmap_repro(host, [port], self.scripts)],
                    refs=[nsedoc("smtp-commands")],
                )
            )
        return out


class SmtpOpenRelay(ScriptCheck):
    """Never tested: a relay test sends mail commands for outside addresses."""

    check_id = "smtp-relay"
    prefix = "MAIL"
    name = "SMTP open relay"

    def matches(self, port: Port) -> bool:
        return _smtp(port) and port.portid != 587

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        return [
            finding(
                "MAIL",
                self.check_id,
                "SMTP open relay not tested",
                Status.MANUAL_CHECK,
                [hp(host, port)],
                "An open relay lets anyone send mail through the server. PortGoblin does not "
                "test this: the test tries to pass mail to outside addresses.",
                observed=f"{hp(host, port)}: SMTP open, relaying not tested",
                reproduce=[
                    f"nmap -Pn -sV --script smtp-open-relay -p {port.portid} {host.address}"
                ],
                manual=[
                    "Run smtp-open-relay only when the rules of engagement allow it: nmap lists "
                    "it as intrusive."
                ],
                refs=[nsedoc("smtp-open-relay")],
            )
            for port in ports
        ]
