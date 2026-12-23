"""VPN gateways, firewalls and other edge devices, from what the scan already collected: page
titles and redirects, Server headers, certificates, nmap's products and ike-version.

A device is named on one strong sign (text only that product sends) or on two weak ones. A page
that only mentions a vendor is neither. No version is known, so nothing here says a device is
vulnerable."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from portgoblin.analysis.services import page_title, server_header
from portgoblin.checks.base import finding, hp
from portgoblin.checks.tls import cert_fields
from portgoblin.core.models import Finding, Host, Port, ScanResult, Status
from portgoblin.intelligence.kev import KevCatalogue, KevEntry

# Where a sign is read from, as Observed names it.
TITLE, PATH, SERVER, SUBJECT, ISSUER, PRODUCT, IKE = (
    "title",
    "redirect",
    "Server header",
    "certificate subject",
    "certificate issuer",
    "nmap product",
    "IKE vendor ID",
)
REDIRECT = re.compile(r"(?:Requested resource was|Did not follow redirect to)\s+(\S+)")
Sign = tuple[str, str]  # (where, pattern), matched without regard to case


@dataclass(frozen=True)
class Device:
    name: str
    strong: tuple[Sign, ...]
    advisories: str  # the vendor's official security advisory page
    kev: tuple[str, str]  # patterns for vendorProject and product in the CISA KEV feed
    weak: tuple[Sign, ...] = ()
    admin: tuple[Sign, ...] = ()  # strong signs of the management login itself
    managed: bool = False  # everything it serves is a management interface


DEVICES = [
    Device(
        "Fortinet FortiGate",
        strong=(
            (PATH, r"/remote/login\b"),
            (SUBJECT, r"commonName=(FG|FW)\w{8,}/organizationName=Fortinet"),
            (ISSUER, r"commonName=(FG|FW|FortiGate)[\w-]*/organizationName=Fortinet"),
            (PRODUCT, r"FortiGate|Fortinet VPN/firewall|FortiOS"),
            (IKE, r"FortiGate"),
        ),
        weak=(
            (TITLE, r"^FortiGate$"),
            (SERVER, r"^x{8}-x{5}$"),
            (ISSUER, r"organizationName=Fortinet"),
        ),
        admin=(
            (TITLE, r"^FortiGate - Login$"),
            (PRODUCT, r"(FortiGate|Fortinet) .*(http config|proxy admin)"),
        ),
        advisories="https://fortiguard.fortinet.com/psirt",
        kev=(r"^Fortinet$", r"FortiOS"),
    ),
    Device(
        "Citrix NetScaler",
        strong=(
            (TITLE, r"^(NetScaler|Citrix) (Gateway|AAA)$"),
            (PATH, r"/vpn/(index|tmindex)\.html|/logon/LogonPoint/"),
            (ISSUER, r"commonName=default \w+/organizationName=Citrix ANG"),
            (PRODUCT, r"NetScaler"),
        ),
        weak=((SERVER, r"^NetScaler\b"), (SUBJECT, r"organizationName=Citrix ANG")),
        admin=((TITLE, r"^(NetScaler|Citrix ADC)( (VPX|MPX|SDX))? - Configuration$"),),
        advisories="https://support.citrix.com/securitybulletins",
        kev=(r"^Citrix$", r"NetScaler|Application Delivery Controller"),
    ),
    Device(
        "Ivanti Connect Secure",
        strong=(
            (TITLE, r"^(Ivanti|Pulse) (Connect|Policy) Secure\b"),
            (PATH, r"/dana-na/"),
            (PRODUCT, r"Pulse Secure VPN|Ivanti Connect Secure|Juniper SA\d+ SSL VPN"),
        ),
        weak=((SUBJECT, r"organizationName=(Pulse Secure|Ivanti)"),),
        admin=((PATH, r"/dana-na/auth/url_admin/"),),
        advisories="https://www.ivanti.com/blog/topics/security-advisory",
        kev=(r"^(Ivanti|Pulse Secure)$", r"Connect Secure"),
    ),
    Device(
        "Palo Alto GlobalProtect",
        strong=(
            (TITLE, r"^GlobalProtect Portal$"),
            (PATH, r"/global-protect/"),
            (PRODUCT, r"GlobalProtect"),
        ),
        weak=((SERVER, r"^PanWeb Server"), (IKE, r"Palo Alto")),
        admin=((PATH, r"/php/login\.php$"),),
        advisories="https://security.paloaltonetworks.com/",
        kev=(r"^Palo Alto Networks$", r"PAN-OS"),
    ),
    Device(
        "Cisco ASA or AnyConnect",
        strong=(
            (PATH, r"/\+CSCOE\+/"),
            (SUBJECT, r"commonName=ASA Temporary Self Signed Certificate"),
            (PRODUCT, r"Cisco (ASA|Adaptive Security Appliance)|AnyConnect"),
        ),
        weak=((TITLE, r"^SSL VPN Service$"), (IKE, r"Cisco (ASA|VPN Concentrator|Unity)")),
        admin=(
            (PATH, r"/admin/public/index\.html"),
            (PRODUCT, r"Cisco ASA firewall (http config|telnetd)"),
        ),
        advisories="https://sec.cloudapps.cisco.com/security/center/publicationListing.x",
        kev=(r"^Cisco$", r"\bASA\b|Adaptive Security Appliance|AnyConnect"),
    ),
    Device(
        "SonicWall",
        strong=(
            (TITLE, r"^SonicWall? - (Virtual Office|Authentication)$"),
            (SERVER, r"^SonicWALL\b"),
            (SUBJECT, r"HTTPS Management Certificate for SonicWALL"),
            (PRODUCT, r"SonicWALL (SSL|firewall)|SonicWall SSL VPN"),
            (IKE, r"SonicWALL"),
        ),
        weak=((TITLE, r"^(Virtual Office|SonicWall)$"), (PATH, r"/cgi-bin/welcome$")),
        admin=(
            (TITLE, r"^SonicWall? - Authentication$"),
            (PRODUCT, r"SonicWALL firewall http config"),
        ),
        advisories="https://psirt.global.sonicwall.com/vuln-list",
        kev=(r"^SonicWall$", r"SonicOS|SMA|Secure Remote Access"),
    ),
    Device(
        "F5 BIG-IP",
        strong=(
            (TITLE, r"^BIG-IP(®|&reg;|\\xC2\\xAE)?\s*- "),
            (PATH, r"/my\.policy$|/tmui/"),
            (SERVER, r"^BIG-?IP$"),
            (PRODUCT, r"F5 BIG-IP"),
        ),
        weak=((SUBJECT, r"organizationName=MyCompany/.*organizationalUnitName=MyOrg"),),
        admin=((TITLE, r"^BIG-IP(®|&reg;|\\xC2\\xAE)?\s*- "), (PATH, r"/tmui/")),
        advisories="https://my.f5.com/manage/s/article/K12201527",
        kev=(r"^F5$", r"BIG-IP"),
    ),
    Device(
        "Sophos Firewall",
        strong=(
            (TITLE, r"^Sophos Firewall$"),
            (PATH, r"/(webconsole|userportal)/webpages/"),
            (SUBJECT, r"commonName=SophosApplianceCertificate_|commonName=Sophos_CA_"),
            (ISSUER, r"commonName=Sophos_CA_"),
            (PRODUCT, r"Sophos/Astaro UTM|Sophos (UTM|Firewall|XG)"),
        ),
        weak=((TITLE, r"^(User Portal|WebAdmin|Sophos)$"), (ISSUER, r"organizationName=Sophos")),
        admin=((PATH, r"/webconsole/webpages/"),),
        advisories="https://www.sophos.com/en-us/security-advisories",
        kev=(r"^Sophos$", r"Firewall|SFOS|CyberoamOS|SG UTM"),
    ),
    Device(
        "WatchGuard Firebox",
        strong=(
            (TITLE, r"^(Fireware|WatchGuard Fireware)( XTM)? (Web UI|User Authentication)$"),
            (SUBJECT, r"organizationName=WatchGuard.*Fireware|commonName=Fireware web CA"),
            (ISSUER, r"commonName=Fireware web CA"),
            (PRODUCT, r"WatchGuard (Fireware|Firebox|FireBox|Firewall)"),
            (IKE, r"WatchGuard"),
        ),
        weak=((PATH, r"/sslvpn_logon\.shtml|/auth/login$"), (ISSUER, r"WatchGuard")),
        admin=(
            (TITLE, r"^(Fireware|WatchGuard Fireware)( XTM)? Web UI$"),
            (PRODUCT, r"WatchGuard .*(web UI|http config)"),
        ),
        advisories="https://psirt.watchguard.com/",
        kev=(r"^WatchGuard$", r"Firebox"),
    ),
    Device(
        "Check Point gateway",
        strong=(
            (TITLE, r"^(Check Point SSL Network Extender|Check Point Mobile Access|Gaia Portal)$"),
            (PATH, r"/sslvpn/Login/Login"),
            (SERVER, r"^Check Point SVN foundation"),
            (PRODUCT, r"Check Point (Firewall-1|FireWall-1|VPN-1)"),
            (IKE, r"Check ?point"),
        ),
        weak=((SERVER, r"^CPWS$"), (SUBJECT, r"commonName=.*VPN Certificate")),
        admin=(
            (TITLE, r"^Gaia Portal$"),
            (PRODUCT, r"Check Point .*http admin"),
        ),
        advisories="https://support.checkpoint.com/security-advisories",
        kev=(r"^Check Point$", r"Security Gateway|Quantum|Multiple Products"),
    ),
    Device(
        "Zyxel firewall",
        strong=(
            (TITLE, r"^(ZyWALL|USG FLEX|USG|ATP|VPN)\s?\d+\w*$"),
            (SUBJECT, r"commonName=(usg|zywall|atp|vpn)[_\w-]*\d+\w*_[0-9A-F]{12}"),
            (PRODUCT, r"ZyXEL ZyWALL|Zyxel (USG|ATP)"),
            (IKE, r"ZyXEL"),
        ),
        weak=((PATH, r"/weblogin\.cgi$"), (SUBJECT, r"organizationName=Zy[Xx]el")),
        admin=(
            (TITLE, r"^(ZyWALL|USG FLEX|USG|ATP|VPN)\s?\d+\w*$"),
            (PRODUCT, r"ZyXEL ZyWALL .*http config"),
        ),
        advisories="https://www.zyxel.com/global/en/support/security-advisories",
        kev=(r"^Zyxel$", r"Firewall|ZyWALL|USG"),
    ),
    Device(
        "MikroTik RouterOS",
        strong=(
            (TITLE, r"^RouterOS router configuration page$|^mikrotik routeros\b"),
            (SERVER, r"^mikrotik HttpProxy"),
            (PRODUCT, r"MikroTik"),
        ),
        weak=((TITLE, r"^RouterOS$"), (PATH, r"/webfig/")),
        admin=(
            (TITLE, r"^RouterOS router configuration page$"),
            (PRODUCT, r"MikroTik (router (http config|config httpd)|WinBox|RouterOS API)"),
        ),
        advisories="https://mikrotik.com/supportsec",
        kev=(r"^MikroTik$", r"RouterOS"),
    ),
    Device(
        "Microsoft Exchange or Outlook on the web",
        strong=(
            (PATH, r"/owa/|/ecp/"),
            (TITLE, r"^(Outlook Web App|Microsoft Outlook Web Access|Exchange Admin Center)$"),
            (PRODUCT, r"^Microsoft Exchange"),
        ),
        weak=((TITLE, r"^Outlook$"), (SUBJECT, r"commonName=(owa|autodiscover)\.")),
        admin=((TITLE, r"^Exchange Admin Center$"), (PATH, r"/ecp/")),
        advisories="https://msrc.microsoft.com/update-guide/",
        kev=(r"^Microsoft$", r"^Exchange"),
    ),
    Device(
        "VMware ESXi",
        strong=(
            (TITLE, r'^("? ?\+ ?ID_EESX_Welcome|VMware ESXi?\b)'),
            (SUBJECT, r"organizationName=VMware, Inc.*VMware ESX Server Default Certificate"),
            (PRODUCT, r"VMware ESX"),
        ),
        weak=(
            (PRODUCT, r"VMware Authentication Daemon"),
            (ISSUER, r"organizationalUnitName=VMware Engineering"),
        ),
        advisories="https://www.broadcom.com/support/vmware-security-advisories",
        kev=(r"^(VMware|Broadcom)$", r"\bESXi?\b"),
        managed=True,
    ),
    Device(
        "VMware vCenter",
        strong=(
            (TITLE, r'^("? ?\+ ?ID_VC_Welcome|VMware vCenter\b|vSphere (Web )?Client$)'),
            (PATH, r"/websso/SAML2/SSO/|/vsphere-client/"),
            (PRODUCT, r"VMware (vCenter|VirtualCenter)"),
        ),
        weak=((ISSUER, r"organizationalUnitName=VMware Engineering"), (PATH, r"/ui/?$")),
        advisories="https://www.broadcom.com/support/vmware-security-advisories",
        kev=(r"^(VMware|Broadcom)$", r"vCenter"),
        managed=True,
    ),
]


@dataclass
class EdgeMatch:
    device: Device
    host: str
    signs: dict[int, list[str]] = field(default_factory=dict)  # port -> what matched there
    targets: dict[int, str] = field(default_factory=dict)  # port -> "ip:port" or "ip:port/udp"
    admin: dict[int, list[str]] = field(default_factory=dict)  # port -> management login signs


def port_texts(port: Port) -> list[tuple[str, str]]:
    """(where, text) for everything a sign can be read from on one port."""
    found: list[tuple[str, str]] = []
    title, header = page_title(port), server_header(port)
    if title:
        found.append((TITLE, title))
    script = port.script("http-title")
    if script:
        # The path alone: a hostname such as my-owa.example.com is not a sign.
        for url in REDIRECT.findall(script.output):
            path = "/" + re.sub(r"^\w+://[^/]*/?", "", url)
            found.append((PATH, path.partition("?")[0]))
    if header:
        found.append((SERVER, header))
    if port.service and port.service.product:
        found.append((PRODUCT, " ".join(x for x in (port.service.product,) if x)))
    cert = port.script("ssl-cert")
    if cert:
        fields = cert_fields(cert)
        found += [(where, fields[key]) for where, key in CERT_KEYS if fields.get(key)]
    ike = port.script("ike-version")
    if ike:
        vendor = re.search(r"vendor_id:\s*(.+)", ike.output)
        if vendor:
            found.append((IKE, vendor.group(1).strip()))
    return found


CERT_KEYS = ((SUBJECT, "Subject"), (ISSUER, "Issuer"))


def _signs(patterns: tuple[Sign, ...], texts: list[tuple[str, str]]) -> list[str]:
    return [
        f'{where} "{text}"'
        for where, text in texts
        if any(w == where and re.search(p, text, re.IGNORECASE) for w, p in patterns)
    ]


def edge_devices(result: ScanResult) -> list[EdgeMatch]:
    out: list[EdgeMatch] = []
    for host in result.live_hosts():
        ports = [
            (port, port_texts(port))
            for port in sorted(host.ports, key=lambda p: (p.protocol, p.portid))
            if port.state == "open"
        ]
        for device in DEVICES:
            match = _match(host, ports, device)
            if match:
                out.append(match)
    return out


def _match(
    host: Host, ports: list[tuple[Port, list[tuple[str, str]]]], device: Device
) -> EdgeMatch | None:
    match = EdgeMatch(device, host.address)
    strong = False
    weak: set[str] = set()
    for port, texts in ports:
        sure = _signs(device.strong + device.admin, texts)
        maybe = [s for s in _signs(device.weak, texts) if s not in sure]
        strong = strong or bool(sure)
        weak.update(maybe)
        if sure or maybe:
            suffix = "/udp" if port.protocol == "udp" else ""
            match.signs[port.portid] = list(dict.fromkeys(sure + maybe))
            match.targets[port.portid] = hp(host, port) + suffix
        admin = _signs(device.admin, texts)
        if device.managed:
            admin = sure
        if admin:
            match.admin[port.portid] = admin
    return match if strong or len(weak) >= 2 else None


def _udp(target: str) -> str:
    return "sudo nmap -Pn -sU -sV" if target.endswith("/udp") else "nmap -Pn -sV"


TARGETED = (
    "VPN gateways, firewalls and similar devices face the internet by design and are often the "
    "first thing attacked when a new vulnerability is published."
)


def edge_findings(matches: list[EdgeMatch], kev: KevCatalogue | None = None) -> list[Finding]:
    """One finding per device: "Edge device version not known" when there are known exploited
    CVEs to check it against, else "Edge device identified". A reachable management login is a
    finding of its own."""
    out: list[Finding] = []
    for match in matches:
        name = match.device.name
        ports = list(match.targets)
        out += kev_findings([match], kev) or [
            finding(
                "EDGE",
                "edge-device",
                "Edge device identified",
                Status.INFO,
                list(match.targets.values()),
                TARGETED,
                observed="\n".join(
                    f"{match.targets[p]}: {name}: {', '.join(match.signs[p])}" for p in ports
                ),
                fix=f"{name}: keep the firmware current and follow the vendor's security "
                f"advisories: {match.device.advisories}",
                reproduce=[f"{_udp(match.targets[p])} -sC -p {p} {match.host}" for p in ports],
            )
        ]
        if match.admin:
            out.append(
                finding(
                    "EXPOSE",
                    "external-exposure",
                    "Management interface exposed to the internet",
                    Status.MEDIUM,
                    [match.targets[p] for p in match.admin],
                    "Anyone can try to log in to the device's management page, and a "
                    "vulnerability in it gives control of the device and the network behind it.",
                    observed="\n".join(
                        f"{match.targets[p]}: {name} management login: {', '.join(signs)}"
                        for p, signs in match.admin.items()
                    ),
                    fix="Allow the management page only from a management network or a VPN, "
                    "never from the internet.",
                    reproduce=[f"nmap -Pn -sV -sC -p {p} {match.host}" for p in match.admin],
                )
            )
    return out


def known_exploited(device: Device, kev: KevCatalogue) -> list[KevEntry]:
    """The device's entries in the CISA KEV catalogue, newest first."""
    vendor, product = device.kev
    found = [
        entry
        for entry in kev.entries.values()
        if re.search(vendor, entry.vendor or "") and re.search(product, entry.product or "")
    ]
    return sorted(found, key=lambda e: (e.date_added or "", e.cve_id), reverse=True)


def kev_findings(matches: list[EdgeMatch], kev: KevCatalogue | None) -> list[Finding]:
    """How many known exploited CVEs each identified product has. The version is not known, so
    this is something to check and never a vulnerability."""
    out: list[Finding] = []
    for match in matches:
        name = match.device.name
        targets = list(match.targets.values())
        if kev is None:
            known = "CISA KEV not checked"
            search = "Search the CISA KEV catalogue for the product."
        else:
            entries = known_exploited(match.device, kev)
            if not entries:
                continue
            newest = entries[0]
            count = f"{len(entries)} known exploited CVE" + ("s" if len(entries) != 1 else "")
            known = f"{count} in CISA KEV, newest {newest.cve_id} (added {newest.date_added})"
            search = f"Compare it with the fixed versions, starting with {newest.cve_id}."
        out.append(
            finding(
                "EDGE",
                "edge-kev",
                "Edge device version not known",
                Status.MANUAL_CHECK,
                targets,
                f"{TARGETED} CISA lists vulnerabilities in this product that attackers have "
                "used. The scan does not show which version is installed, so this does not say "
                "the device is affected.",
                observed="\n".join(
                    f"{t}: {name}: {', '.join(match.signs[p])}; version not known; {known}"
                    for p, t in match.targets.items()
                ),
                fix=f"{name}: check the installed version against the vendor's security "
                f"advisories: {match.device.advisories}",
                reproduce=[
                    f"{_udp(match.targets[p])} -sC -p {p} {match.host}" for p in match.targets
                ],
                manual=[
                    "Ask the client for the installed firmware version and build.",
                    search,
                ],
                refs=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
            )
        )
    return out
