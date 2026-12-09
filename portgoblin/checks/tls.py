"""TLS on any service: certificate (ssl-cert) and protocols and ciphers (ssl-enum-ciphers).

ssl-enum-ciphers is in the intrusive category (it makes many handshakes). It is on the
allowlist because the tester confirmed it.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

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

# shortport.ssl's LIKELY_SSL_SERVICES in nmap 7.94, plus tunnel=ssl from -sV.
TLS_SERVICES = {
    "ftps",
    "ftps-data",
    "ftps-control",
    "https",
    "https-alt",
    "imaps",
    "ircs",
    "ldapssl",
    "ms-wbt-server",
    "pop3s",
    "sip-tls",
    "smtps",
    "telnets",
    "tor-orport",
}
# Levels match ProbeGoblin's for the same weakness.
PROTOCOLS: dict[str, tuple[Status, str, str]] = {
    "SSLv2": (Status.HIGH, "SSLv2 offered", "SSLv2 is broken (DROWN) and long prohibited."),
    "SSLv3": (Status.HIGH, "SSLv3 offered", "SSLv3 is broken (POODLE) and deprecated (RFC 7568)."),
    "TLSv1.0": (Status.LOW, "TLS 1.0 offered", "TLS 1.0 is deprecated (RFC 8996)."),
    "TLSv1.1": (Status.LOW, "TLS 1.1 offered", "TLS 1.1 is deprecated (RFC 8996)."),
}
LEGACY = tuple(PROTOCOLS)
# nmap grades a suite A (strong) to F. Used when nmap gives no warning that names the problem.
GRADE_LEVELS = {"F": Status.HIGH, "E": Status.MEDIUM, "D": Status.MEDIUM, "C": Status.LOW}
WEAK_GRADES = tuple(GRADE_LEVELS)
# nmap ssl-enum-ciphers 7.94 warnings, each a problem with its own level.
WARNINGS: list[tuple[re.Pattern, Status, str, str]] = [
    (
        re.compile(r"^Anonymous key exchange"),
        Status.HIGH,
        "Anonymous key exchange cipher suites offered",
        "Anonymous suites do not authenticate the server, so anyone on the path can intercept.",
    ),
    (
        re.compile(r"^Export key exchange"),
        Status.HIGH,
        "Export cipher suites offered",
        "Export-grade key exchange can be broken quickly (FREAK, Logjam).",
    ),
    (
        re.compile(r"^Broken cipher RC4"),
        Status.MEDIUM,
        "RC4 cipher suites offered",
        "RC4 has keystream biases that leak plaintext and is prohibited (RFC 7465).",
    ),
    (
        re.compile(r"^64-bit block cipher"),
        Status.MEDIUM,
        "64-bit block cipher suites offered",
        "64-bit block ciphers such as 3DES are open to SWEET32 on long connections.",
    ),
    (
        re.compile(r"^CBC-mode cipher in SSLv3"),
        Status.MEDIUM,
        "CBC cipher suites in SSLv3",
        "CBC suites in SSLv3 are open to POODLE (CVE-2014-3566).",
    ),
    (
        re.compile(r"^Ciphersuite uses MD5"),
        Status.LOW,
        "Cipher suites with MD5 integrity offered",
        "MD5 is a broken hash and should not protect message integrity.",
    ),
    (
        re.compile(r"^Key exchange .* of lower strength than certificate key"),
        Status.LOW,
        "Key exchange weaker than the certificate offered",
        "The key exchange is weaker than the certificate key, so it sets the real strength.",
    ),
    (
        re.compile(r"^Forward Secrecy not supported"),
        Status.LOW,
        "No forward secrecy",
        "Without forward secrecy, a stolen server key decrypts recorded past sessions.",
    ),
]
# Certificate warnings are reported by the certificate checks instead.
CERT_WARNING = re.compile(r"certificate signature|RSA exponent", re.IGNORECASE)
CIPHER_LINE = re.compile(r"^\s+(TLS_\S+|SSL_\S+).* - ([A-F])$")
CIPHER_FIX = (
    "Remove the weak suites (anonymous, export, NULL, RC4, 3DES, MD5 and small DH groups) from "
    "the server's TLS configuration."
)


def tls_port(port: Port) -> bool:
    if not port.service:
        return False
    return port.service.tunnel == "ssl" or (port.service.name or "") in TLS_SERVICES


def parse_ciphers(output: str) -> tuple[list[str], str | None, list[str]]:
    protocols = re.findall(r"^\s{2}(SSLv\d|TLSv1\.\d):\s*$", output, re.MULTILINE)
    least = re.search(r"least strength:\s*(\w)", output)
    warnings = []
    in_warnings = False
    for line in output.splitlines():
        if line.strip() == "warnings:":
            in_warnings = True
            continue
        if in_warnings:
            if line.startswith("      ") and line.strip():
                if line.strip() not in warnings:
                    warnings.append(line.strip())
            else:
                in_warnings = False
    return protocols, least.group(1) if least else None, warnings


def graded_ciphers(output: str, grades: tuple[str, ...]) -> list[str]:
    """Cipher suites nmap gave one of these grades, in output order, without repeats."""
    found = []
    for line in output.splitlines():
        match = CIPHER_LINE.match(line)
        if match and match.group(2) in grades and match.group(1) not in found:
            found.append(match.group(1))
    return found


# Which suites a warning is about, by name, so Observed can list them.
SUITE_NAMES = {
    "Anonymous key exchange cipher suites offered": re.compile(r"_anon_"),
    "Export cipher suites offered": re.compile(r"EXPORT"),
    "RC4 cipher suites offered": re.compile(r"_RC4_"),
    "64-bit block cipher suites offered": re.compile(r"3DES|IDEA|_DES_"),
    "Cipher suites with MD5 integrity offered": re.compile(r"_MD5$"),
}


def suites_named(output: str, title: str) -> list[str]:
    pattern = SUITE_NAMES.get(title)
    if pattern is None:
        return []
    found = []
    for line in output.splitlines():
        match = CIPHER_LINE.match(line)
        if match and pattern.search(match.group(1)) and match.group(1) not in found:
            found.append(match.group(1))
    return found


def _listed(names: list[str], limit: int = 5) -> str:
    shown = ", ".join(names[:limit])
    return shown + (f" (+{len(names) - limit} more)" if len(names) > limit else "")


def cipher_problems(output: str) -> tuple[list[Problem], str | None]:
    """Problems from ssl-enum-ciphers, and nmap's least strength grade."""
    _protocols, least, warnings = parse_ciphers(output)
    problems: list[Problem] = []
    unknown: list[str] = []
    for warning in warnings:
        if CERT_WARNING.search(warning):
            continue
        for pattern, level, title, why in WARNINGS:
            if pattern.search(warning):
                # nmap repeats a warning under every protocol that offers the suites.
                if any(p.title == title for p in problems):
                    break
                named = suites_named(output, title)
                detail = f"{_listed(named)} (nmap: {warning})" if named else f"nmap: {warning}"
                problems.append(Problem(level, title, detail, why, CIPHER_FIX))
                break
        else:
            unknown.append(warning)
    if least in GRADE_LEVELS and (unknown or not problems):
        weak = graded_ciphers(output, WEAK_GRADES)
        detail = f"nmap least strength {least}"
        if weak:
            detail += f": {_listed(weak)}"
        if unknown:
            detail += f" (nmap: {'; '.join(unknown)})"
        problems.append(
            Problem(
                GRADE_LEVELS[least],
                f"Cipher suites graded {least} by nmap offered",
                detail,
                "Some offered cipher suites give weak protection to clients that negotiate them.",
                CIPHER_FIX,
            )
        )
    return problems, least


def sni_name(host: Host) -> str | None:
    """The scope hostname to send as SNI, when the tester gave the host as a hostname."""
    return host.user_hostnames[0] if host.user_hostnames else None


def parse_cert(output: str) -> dict[str, str]:
    fields = {}
    for line in output.splitlines():
        key, sep, value = line.partition(":")
        if sep and key.strip() in (
            "Subject",
            "Issuer",
            "Public Key type",
            "Public Key bits",
            "Signature Algorithm",
            "Not valid before",
            "Not valid after",
        ):
            fields[key.strip()] = value.strip()
    return fields


def _parse_time(value: str) -> datetime | None:
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


class TlsCheck(ScriptCheck):
    check_id = "tls"
    prefix = "TLS"
    name = "TLS"
    scripts = ("ssl-cert", "ssl-enum-ciphers")

    def __init__(self, now: datetime | None = None) -> None:
        self.now = now

    def matches(self, port: Port) -> bool:
        return tls_port(port)

    def host_args(self, host: Host) -> str | None:
        name = sni_name(host)
        return f"tls.servername={name}" if name else None

    def fresh_scripts(self, host: Host) -> tuple[str, ...]:
        # The scan connected by IP, so its ssl-cert output may be the default certificate.
        return self.scripts if sni_name(host) else ()

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        now = self.now or datetime.now(UTC)
        out: list[Finding] = []
        for port in ports:
            target = hp(host, port)
            ciphers = results.port_output(port, "ssl-enum-ciphers")
            cert = results.port_output(port, "ssl-cert")
            if ciphers:
                out += self._ciphers(host, port, target, ciphers)
            if cert:
                out += self._cert(host, port, target, cert, now)
            if not ciphers and not cert and {"ssl-cert", "ssl-enum-ciphers"} <= results.ran:
                out.append(self.not_assessed(host, [port], "no TLS handshake completed"))
        return out

    def _ciphers(self, host: Host, port: Port, target: str, output: str) -> list[Finding]:
        protocols, least, _warnings = parse_ciphers(output)
        repro = [nmap_repro(host, [port], ("ssl-enum-ciphers",), args=self.host_args(host))]
        out = []
        legacy = [
            Problem(level, title, f"{name} accepted", why, "Offer TLS 1.2 and 1.3 only.")
            for name, (level, title, why) in PROTOCOLS.items()
            if name in protocols
        ]
        if legacy:
            out.append(
                grouped_finding(
                    self.prefix,
                    self.check_id,
                    target,
                    legacy,
                    "Legacy SSL or TLS protocols offered",
                    repro,
                    refs=[
                        "https://www.rfc-editor.org/rfc/rfc8996",
                        "https://www.rfc-editor.org/rfc/rfc7568",
                        nsedoc("ssl-enum-ciphers"),
                    ],
                )
            )
        weak, least = cipher_problems(output)
        if weak:
            out.append(
                grouped_finding(
                    self.prefix,
                    self.check_id,
                    target,
                    weak,
                    "Weak TLS cipher suites offered",
                    repro,
                    refs=[nsedoc("ssl-enum-ciphers")],
                    rating=f"nmap ssl-enum-ciphers least strength {least or 'not given'}",
                )
            )
        if not legacy and not weak and protocols:
            out.append(
                finding(
                    self.prefix,
                    self.check_id,
                    "Legacy SSL or TLS protocols offered",
                    Status.OK,
                    [target],
                    "Only TLS 1.2 or later with nmap grade A or B suites.",
                    observed=f"{target}: {', '.join(protocols)}, least strength {least}",
                    reproduce=repro,
                )
            )
        return out

    def _cert(
        self, host: Host, port: Port, target: str, output: str, now: datetime
    ) -> list[Finding]:
        fields = parse_cert(output)
        repro = [nmap_repro(host, [port], ("ssl-cert",), args=self.host_args(host))]
        out = []
        not_after = _parse_time(fields.get("Not valid after", ""))
        if not_after and not_after < now:
            out.append(
                finding(
                    self.prefix,
                    self.check_id,
                    "Expired TLS certificate",
                    Status.MEDIUM,
                    [target],
                    "Clients either warn or fail, and users who are used to clicking through "
                    "warnings are easier to intercept.",
                    observed=f"{target}: expired {fields['Not valid after']} UTC "
                    f"(subject {fields.get('Subject', '?')})",
                    fix="Renew the certificate.",
                    reproduce=repro,
                )
            )
        problems = []
        cert_fix = (
            "Reissue the certificate with an RSA key of 2048 bits or more (or ECDSA) and a "
            "SHA-256 signature."
        )
        bits = fields.get("Public Key bits", "")
        key_type = fields.get("Public Key type", "").lower()
        if key_type in ("rsa", "dsa") and bits.isdigit() and int(bits) < 2048:
            problems.append(
                Problem(
                    Status.MEDIUM,
                    "TLS certificate key under 2048 bits",
                    f"{key_type.upper()} {bits}-bit key",
                    "Keys under 2048 bits are below current minimums and may be factorable.",
                    cert_fix,
                )
            )
        signature = fields.get("Signature Algorithm", "")
        for algorithm, label in (("md5", "MD5"), ("sha1", "SHA-1")):
            if algorithm in signature.lower():
                problems.append(
                    Problem(
                        Status.MEDIUM,
                        f"TLS certificate signed with {label}",
                        f"signature {signature}",
                        f"{label} signatures can be forged with collision attacks.",
                        cert_fix,
                    )
                )
                break
        if problems:
            out.append(
                grouped_finding(
                    self.prefix,
                    self.check_id,
                    target,
                    problems,
                    "Weak TLS certificate key or signature",
                    repro,
                )
            )
        subject, issuer = fields.get("Subject"), fields.get("Issuer")
        if subject and issuer and subject == issuer:
            out.append(
                finding(
                    self.prefix,
                    self.check_id,
                    "Self-signed TLS certificate",
                    Status.LOW,
                    [target],
                    "Clients cannot verify the server, so they must trust it on first use or "
                    "ignore warnings, which makes interception easier. LOW because it is common "
                    "on internal services.",
                    observed=f"{target}: subject and issuer {subject}",
                    fix="Use a certificate from a trusted (internal or public) CA.",
                    reproduce=repro,
                )
            )
        return out
