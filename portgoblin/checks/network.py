"""UDP services often reachable from the internet: DNS (dns-recursion), NTP (ntp-info) and IKE
VPNs (ike-version). Zone transfers, NTP monlist and IKE aggressive mode are given as commands
to run by hand."""

from __future__ import annotations

import re

from portgoblin.checks.base import (
    ScriptCheck,
    ScriptResults,
    finding,
    hp,
    nmap_repro,
    nsedoc,
    service_name,
)
from portgoblin.core.models import Finding, Host, Port, Status

NTP_KEYS = ("version", "processor", "system", "refid")
ROOT_NEEDED = "Needs root: ike-scan sends from UDP port 500."


def _values(output: str, keys: tuple[str, ...]) -> dict[str, str]:
    found = {}
    for line in output.splitlines():
        key, _, value = line.strip().partition(":")
        if key in keys and value.strip():
            found[key] = value.strip()
    return found


class DnsRecursion(ScriptCheck):
    check_id = "dns-recursion"
    prefix = "DNS"
    name = "DNS recursion"
    protocol = "udp"
    scripts = ("dns-recursion",)

    def matches(self, port: Port) -> bool:
        return port.portid == 53  # the script only runs on 53/udp

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = f"{hp(host, port)}/udp"
            output = results.port_output(port, "dns-recursion") or ""
            repro = [
                nmap_repro(host, [port], self.scripts, udp=True),
                f"dig @{host.address} example.com A +recurse",
            ]
            if "Recursion appears to be enabled" in output:
                out.append(
                    finding(
                        "DNS",
                        self.check_id,
                        "Open DNS recursion",
                        Status.MEDIUM,
                        [target],
                        "The server looks up any name for anyone. Open resolvers are used to "
                        "amplify denial of service attacks and are easier to poison.",
                        observed=f"{target}: answered a recursive lookup of an outside name",
                        fix="Allow recursion only for the client's own networks (BIND: "
                        "allow-recursion), or turn it off on an authoritative server.",
                        reproduce=repro,
                        refs=[nsedoc("dns-recursion")],
                    )
                )
            elif "dns-recursion" in results.ran:
                out.append(
                    finding(
                        "DNS",
                        self.check_id,
                        "Open DNS recursion",
                        Status.OK,
                        [target],
                        "A recursive lookup of an outside name was not answered.",
                        reproduce=repro,
                    )
                )
        return out


class _ZoneTransfer(ScriptCheck):
    """Never tried: it needs the client's domain names."""

    prefix = "DNS"
    name = "DNS zone transfer"

    def matches(self, port: Port) -> bool:
        return service_name(port) == "domain" or (port.portid == 53 and not service_name(port))

    def ports(self, host: Host) -> list[Port]:
        found = super().ports(host)
        if self.protocol == "udp" and any(
            p.protocol == "tcp" and p.state == "open" and self.matches(p) for p in host.ports
        ):
            return []  # reported on the TCP port, which a transfer uses
        return found

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = hp(host, port) + ("/udp" if port.protocol == "udp" else "")
            number = f" -p {port.portid}" if port.portid != 53 else ""
            out.append(
                finding(
                    "DNS",
                    "dns-zone-transfer",
                    "DNS zone transfer not tested",
                    Status.MANUAL_CHECK,
                    [target],
                    "A zone transfer lists every name in the zone, including internal ones. "
                    "PortGoblin does not try it: it needs the client's domain names.",
                    observed=f"{target}: DNS open, zone transfer not tested",
                    reproduce=[f"dig axfr @{host.address}{number} <domain>"],
                    manual=["Run it for each of the client's domains this server answers for."],
                )
            )
        return out


class ZoneTransferTcp(_ZoneTransfer):
    check_id = "dns-zone-transfer"
    protocol = "tcp"


class ZoneTransferUdp(_ZoneTransfer):
    check_id = "dns-zone-transfer-udp"
    protocol = "udp"


class NtpInfo(ScriptCheck):
    check_id = "ntp-info"
    prefix = "NTP"
    name = "NTP information"
    protocol = "udp"
    scripts = ("ntp-info",)

    def matches(self, port: Port) -> bool:
        return service_name(port) == "ntp" or port.portid == 123

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = f"{hp(host, port)}/udp"
            values = _values(results.port_output(port, "ntp-info") or "", NTP_KEYS)
            # Without control queries only the time comes back, which discloses nothing.
            if "version" in values or "system" in values:
                out.append(
                    finding(
                        "NTP",
                        self.check_id,
                        "NTP discloses version and host details",
                        Status.INFO,
                        [target],
                        "The server answers NTP control queries, which give its version, "
                        "operating system and time source to anyone.",
                        observed=f"{target}: " + ", ".join(f"{k}={v}" for k, v in values.items()),
                        fix="Refuse control queries (ntp.conf: restrict default noquery).",
                        reproduce=[nmap_repro(host, [port], self.scripts, udp=True)],
                        refs=[nsedoc("ntp-info")],
                    )
                )
            out.append(
                finding(
                    "NTP",
                    "ntp-monlist",
                    "NTP monlist not tested",
                    Status.MANUAL_CHECK,
                    [target],
                    "Old ntpd versions answer monlist with up to 600 addresses, which is used to "
                    "amplify denial of service attacks. PortGoblin does not send it: nmap lists "
                    "ntp-monlist as intrusive.",
                    observed=f"{target}: NTP open, monlist not tested",
                    reproduce=[
                        f"sudo nmap -Pn -sU --script ntp-monlist -p {port.portid} {host.address}"
                    ],
                    manual=["Run it only when the rules of engagement allow intrusive scripts."],
                    refs=[nsedoc("ntp-monlist")],
                )
            )
        return out


class IkeVpn(ScriptCheck):
    check_id = "ike-version"
    prefix = "IKE"
    name = "IKE VPN"
    protocol = "udp"
    scripts = ("ike-version",)

    def matches(self, port: Port) -> bool:
        return service_name(port) == "isakmp" or port.portid == 500

    def evaluate(self, host: Host, ports: list[Port], results: ScriptResults) -> list[Finding]:
        out: list[Finding] = []
        for port in ports:
            target = f"{hp(host, port)}/udp"
            output = results.port_output(port, "ike-version") or ""
            vendor = re.search(r"vendor_id:\s*(.+)", output)
            attributes = [
                line.strip()
                for line in output.partition("attributes:")[2].splitlines()
                if line.strip()
            ]
            label = port.service.label if port.service else "isakmp"
            detail = vendor.group(1).strip() if vendor else label
            if attributes:
                detail += f" ({', '.join(attributes)})"
            out.append(
                finding(
                    "IKE",
                    self.check_id,
                    "IKE VPN identified",
                    Status.INFO,
                    [target],
                    "An IPsec VPN gateway answers here. Listed so the client can confirm it is "
                    "meant to be reachable and kept patched.",
                    observed=f"{target}: {detail}",
                    reproduce=[nmap_repro(host, [port], self.scripts, udp=True)],
                    refs=[nsedoc("ike-version")],
                )
            )
            out.append(
                finding(
                    "IKE",
                    "ike-aggressive-mode",
                    "IKE aggressive mode not tested",
                    Status.MANUAL_CHECK,
                    [target],
                    "In aggressive mode a gateway that uses a pre-shared key sends a hash of it "
                    "to anyone who asks, which can then be cracked offline.",
                    observed=f"{target}: IKE open, aggressive mode not tested",
                    fix="Turn aggressive mode off, or use certificates instead of a pre-shared "
                    "key.",
                    reproduce=[f"sudo ike-scan -M -A --id=vpn {host.address}"],
                    manual=[
                        "A reply with a Hash payload means aggressive mode is on. Try the group "
                        f"names the client gives you as --id. {ROOT_NEEDED}"
                    ],
                )
            )
        return out
