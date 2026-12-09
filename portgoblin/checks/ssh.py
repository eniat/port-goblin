"""SSH: weak algorithms offered (ssh2-enum-algos). Host keys (ssh-hostkey) are collected in the
same nmap call so the report can spot hosts that share a key."""

from __future__ import annotations

import re

from portgoblin.checks.base import (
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

SECTION = re.compile(r"^\s*(\w+_algorithms):\s*\(\d+\)\s*$")

# Only algorithms with a published reason to drop them. hmac-sha1 and umac-64 are still
# in OpenSSH's defaults and are not flagged. Each category is one problem with its own level;
# an algorithm counts in the first category that matches it.
CATEGORIES: list[tuple[str, re.Pattern, Status, str, str, str]] = [
    # (section, pattern, level, title, why, sshd_config option)
    (
        "encryption_algorithms",
        re.compile(r"^none$"),
        Status.HIGH,
        "SSH none cipher offered",
        "The session can be sent with no encryption at all.",
        "Ciphers",
    ),
    (
        "mac_algorithms",
        re.compile(r"^none$"),
        Status.HIGH,
        "SSH none MAC offered",
        "The session can be sent with no integrity protection.",
        "MACs",
    ),
    (
        "encryption_algorithms",
        re.compile(r"^arcfour"),
        Status.MEDIUM,
        "SSH RC4 ciphers offered",
        "RC4 has known keystream biases and is deprecated for SSH (RFC 8758).",
        "Ciphers",
    ),
    (
        "kex_algorithms",
        re.compile(r"group1-"),
        Status.MEDIUM,
        "SSH 1024-bit group key exchange offered",
        "A 1024-bit Diffie-Hellman group with SHA-1 is below current minimums (RFC 9142).",
        "KexAlgorithms",
    ),
    (
        "encryption_algorithms",
        re.compile(r"^(3des|blowfish|cast128|des)"),
        Status.LOW,
        "SSH 64-bit block ciphers offered",
        "64-bit block ciphers weaken over long sessions (birthday attacks such as SWEET32).",
        "Ciphers",
    ),
    (
        "encryption_algorithms",
        re.compile(r"-cbc(@|$)"),
        Status.LOW,
        "SSH CBC mode ciphers offered",
        "CBC mode in SSH has known plaintext-recovery weaknesses; CTR and GCM modes avoid them.",
        "Ciphers",
    ),
    (
        "kex_algorithms",
        re.compile(r"-sha1(-|@|$)"),
        Status.LOW,
        "SSH SHA-1 key exchange offered",
        "Key exchange using SHA-1 is deprecated (RFC 9142).",
        "KexAlgorithms",
    ),
    (
        "mac_algorithms",
        re.compile(r"md5"),
        Status.LOW,
        "SSH MD5 MACs offered",
        "MD5 is a broken hash and should not protect session integrity.",
        "MACs",
    ),
    (
        "mac_algorithms",
        re.compile(r"-96(@|$)"),
        Status.LOW,
        "SSH 96-bit MACs offered",
        "Truncated 96-bit MACs give less integrity protection.",
        "MACs",
    ),
    (
        "server_host_key_algorithms",
        re.compile(r"^ssh-dss$"),
        Status.LOW,
        "SSH DSA host key offered",
        "DSA host keys are weak and removed from OpenSSH.",
        "HostKeyAlgorithms",
    ),
    (
        "server_host_key_algorithms",
        re.compile(r"^ssh-rsa$"),
        Status.LOW,
        "SSH RSA SHA-1 host key signature offered",
        "ssh-rsa signs with SHA-1 (RFC 8332) and is disabled by default since OpenSSH 8.8.",
        "HostKeyAlgorithms",
    ),
]


def parse_algorithms(output: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in output.splitlines():
        match = SECTION.match(line)
        if match:
            current = match.group(1)
            sections[current] = []
        elif current and line.strip():
            sections[current].append(line.strip())
    return sections


def weak_algorithms(sections: dict[str, list[str]]) -> list[Problem]:
    """One problem per weak category, listing the algorithms that fall in it."""
    found: dict[str, list[str]] = {}
    for section, names in sections.items():
        for name in names:
            for cat_section, pattern, _level, title, _why, _option in CATEGORIES:
                if cat_section == section and pattern.search(name):
                    found.setdefault(title, []).append(name)
                    break
    problems = []
    for _section, _pattern, level, title, why, option in CATEGORIES:
        if title in found:
            problems.append(
                Problem(
                    level,
                    title,
                    ", ".join(found[title]),
                    why,
                    f"Remove them from {option} in sshd_config, then restart sshd.",
                )
            )
    return problems


class SshAlgorithms(ScriptCheck):
    check_id = "ssh-algorithms"
    prefix = "SSH"
    name = "SSH algorithms"
    scripts = ("ssh2-enum-algos", "ssh-hostkey")

    def matches(self, port: Port) -> bool:
        return bool(port.service and port.service.name == "ssh")

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            output = results.port_output(port, "ssh2-enum-algos")
            target = hp(host, port)
            if not output:
                if "ssh2-enum-algos" in results.ran:
                    out.append(self.not_assessed(host, [port], "ssh2-enum-algos returned nothing"))
                continue
            sections = parse_algorithms(output)
            if not sections:
                out.append(self.not_assessed(host, [port], "could not parse nmap output"))
                continue
            weak = weak_algorithms(sections)
            repro = [nmap_repro(host, [port], ("ssh2-enum-algos",))]
            if weak:
                out.append(
                    grouped_finding(
                        self.prefix,
                        self.check_id,
                        target,
                        weak,
                        "Weak SSH algorithms offered",
                        repro + [f"ssh -vv {host.address} -p {port.portid}  (shows offers)"],
                        refs=[
                            nsedoc("ssh2-enum-algos"),
                            "https://www.rfc-editor.org/rfc/rfc9142",
                            "https://www.rfc-editor.org/rfc/rfc8758",
                        ],
                    )
                )
            else:
                out.append(
                    finding(
                        self.prefix,
                        self.check_id,
                        "Weak SSH algorithms offered",
                        Status.OK,
                        [target],
                        "No algorithms from the weak list were offered.",
                        reproduce=repro,
                    )
                )
        return out
