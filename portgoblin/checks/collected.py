"""Findings read from scripts the service scan already ran. Nothing here sends traffic.

NTLM details, Basic authentication over HTTP, Java debug ports, Java RMI and AJP."""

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

NTLM_SCRIPTS = {
    "http-ntlm-info": "HTTP",
    "smtp-ntlm-info": "SMTP",
    "imap-ntlm-info": "IMAP",
    "pop3-ntlm-info": "POP3",
    "ms-sql-ntlm-info": "MSSQL",
    "telnet-ntlm-info": "Telnet",
}
NTLM_KEYS = (
    "Target_Name",
    "NetBIOS_Domain_Name",
    "NetBIOS_Computer_Name",
    "DNS_Domain_Name",
    "DNS_Computer_Name",
    "Product_Version",
)
BASIC_AUTH = re.compile(r"^\s*Basic\b\s*(.*)$", re.MULTILINE | re.IGNORECASE)


def _output(port: Port, script_id: str) -> str:
    script = port.script(script_id)
    return script.output if script else ""


def ntlm_finding(host: Host, port: Port, script: str, service: str, output: str) -> Finding | None:
    """What an NTLM challenge gave away, for any service that sent one."""
    values = {}
    for line in output.splitlines():
        key, _, value = line.strip().partition(":")
        if key in NTLM_KEYS and value.strip():
            values[key] = value.strip()
    if not values:
        return None
    target = hp(host, port)
    return finding(
        "NTLM",
        "ntlm-info",
        "NTLM discloses host and domain names",
        Status.INFO,
        [target],
        "The NTLM challenge gives domain, host name and Windows build to anyone "
        "who connects. Useful for password spraying and phishing.",
        observed=f"{target}: {service}: " + ", ".join(f"{k}={v}" for k, v in values.items()),
        fix="Turn NTLM authentication off on internet-facing services, or put them "
        "behind a VPN.",
        reproduce=[nmap_repro(host, [port], [script])],
        refs=[nsedoc(script)],
    )


class NtlmInfo(ScriptCheck):
    check_id = "ntlm-info"
    prefix = "NTLM"
    name = "NTLM information"
    collected = True

    def matches(self, port: Port) -> bool:
        return any(_output(port, script) for script in NTLM_SCRIPTS)

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        found = []
        for port in ports:
            script, service = next((s, n) for s, n in NTLM_SCRIPTS.items() if _output(port, s))
            found.append(ntlm_finding(host, port, script, service, _output(port, script)))
        return [f for f in found if f]


class BasicAuthOverHttp(ScriptCheck):
    check_id = "http-auth"
    prefix = "WEB"
    name = "Basic authentication over HTTP"
    collected = True

    def matches(self, port: Port) -> bool:
        return not is_tls(port) and bool(BASIC_AUTH.search(_output(port, "http-auth")))

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            match = BASIC_AUTH.search(_output(port, "http-auth"))
            target = hp(host, port)
            detail = f" ({match.group(1).strip()})" if match and match.group(1).strip() else ""
            out.append(
                finding(
                    "WEB",
                    self.check_id,
                    "Basic authentication over plain HTTP",
                    Status.HIGH,
                    [target],
                    "Basic authentication sends the username and password, only base64 encoded, "
                    "with every request. Over plain HTTP anyone on the path can read them.",
                    observed=f"{target}: WWW-Authenticate: Basic{detail}",
                    fix="Serve the page over HTTPS only and redirect HTTP before asking for "
                    "credentials.",
                    reproduce=[
                        nmap_repro(host, [port], ["http-auth"]),
                        f"curl -sI http://{target}/",
                    ],
                    refs=[nsedoc("http-auth")],
                )
            )
        return out


class JavaDebugPort(ScriptCheck):
    check_id = "jdwp"
    prefix = "JAVA"
    name = "Java debug port"
    collected = True

    def matches(self, port: Port) -> bool:
        return service_name(port) == "jdwp" or bool(_output(port, "jdwp-info"))

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = hp(host, port)
            lines = [line.strip() for line in _output(port, "jdwp-info").splitlines()]
            wanted = ("Name of the OS", "Java version", "Username")
            details = ", ".join(line for line in lines if line.startswith(wanted))
            label = port.service.label if port.service else "jdwp"
            out.append(
                finding(
                    "JAVA",
                    self.check_id,
                    "Java debug port reachable",
                    Status.CRITICAL,
                    [target],
                    "The Java Debug Wire Protocol has no authentication. Anyone who can reach it "
                    "can run code as the Java process.",
                    observed=f"{target}: JDWP answered ({details or label})",
                    fix="Turn the debug agent off (remove -agentlib:jdwp or -Xrunjdwp from the "
                    "Java options), or bind it to localhost.",
                    reproduce=[nmap_repro(host, [port], ["jdwp-info"])],
                    refs=[nsedoc("jdwp-info")],
                )
            )
        return out


class JavaRemoting(ScriptCheck):
    check_id = "java-remoting"
    prefix = "JAVA"
    name = "Java RMI and AJP"
    collected = True

    def matches(self, port: Port) -> bool:
        return bool(_output(port, "rmi-dumpregistry") or _output(port, "ajp-methods"))

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = hp(host, port)
            rmi = _output(port, "rmi-dumpregistry")
            script = "rmi-dumpregistry" if rmi else "ajp-methods"
            lines = [line for line in (rmi or _output(port, script)).splitlines() if line.strip()]
            if rmi:
                # Registered names are the least indented lines; their classes are below them.
                indent = min((len(x) - len(x.lstrip()) for x in lines), default=0)
                names = [x.strip() for x in lines if len(x) - len(x.lstrip()) == indent]
                detail = f"RMI registry lists {', '.join(names)}"
            else:
                detail = f"AJP answered, {lines[0].strip()}" if lines else "AJP answered"
            out.append(
                finding(
                    "JAVA",
                    self.check_id,
                    "Java RMI or AJP exposed",
                    Status.MEDIUM,
                    [target],
                    "RMI and AJP are meant for other servers, not for clients. RMI registries "
                    "are open to deserialisation and JMX attacks, and AJP to request smuggling "
                    "and file reads on unpatched Tomcat (Ghostcat, CVE-2020-1938).",
                    observed=f"{target}: {detail}",
                    fix="Bind the port to localhost or allow only the servers that use it at the "
                    "firewall. On Tomcat, remove the AJP connector if it is not used, or set a "
                    "secret on it.",
                    reproduce=[nmap_repro(host, [port], [script])],
                    refs=[nsedoc(script)],
                )
            )
        return out
