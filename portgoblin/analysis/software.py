"""What runs on a port and its exact version, from nmap's CPEs, product and version, and the
scripts the service scan runs by default.

nmap often knows the version without putting it in the CPE (Samba), or leaves a whole Server
header in the product ("Apache/2.4.18 (Ubuntu)"). A range such as "3.X - 4.X" is not a version
and is never used as one."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from portgoblin.core.models import Port
from portgoblin.intelligence.nvd import cpe22_to_23, cpe_version, split23, vendor_product

DISTRO_RE = re.compile(
    r"\b(Ubuntu|Debian|Red Hat|RHEL|CentOS|Rocky|AlmaLinux|SUSE|Fedora)\b|"
    r"\b(deb\d+u\d+|\d+ubuntu\d|el\d+)\b",
    re.IGNORECASE,
)
# "3.X - 4.X", "2.0.X", "8.3.0 - 8.3.7", "1.0.0 or later"
RANGE_RE = re.compile(r"\s-\s|\bor\b|\bto\b|\.x\b|[<>*]", re.IGNORECASE)
# The upstream part of a version: 4.3.11 from 4.3.11-Ubuntu, 8.9p1 from "8.9p1 Ubuntu 3".
UPSTREAM_RE = re.compile(r"^\d+(?:\.\d+)*(?:[a-z]{1,2}|p\d+|-P\d+)?(?=$|[\s+~_-])")
# Products that announce themselves as "Name/version", with the CPE nmap gives them.
BANNER_NAMES = {
    "apache": ("Apache httpd", "apache:http_server"),
    "nginx": ("nginx", "igor_sysoev:nginx"),
    "openresty": ("OpenResty", "openresty:ngx_openresty"),
    "microsoft-iis": ("Microsoft IIS httpd", "microsoft:internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd:lighttpd"),
    "openssl": ("OpenSSL", "openssl:openssl"),
    "php": ("PHP", "php:php"),
    "gunicorn": ("Gunicorn", "gunicorn:gunicorn"),
    "werkzeug": ("Werkzeug httpd", "palletsprojects:werkzeug"),
    "thttpd": ("thttpd", "acme:thttpd"),
    "mini_httpd": ("mini_httpd", "acme:mini_httpd"),
    "boa": ("Boa httpd", "boa:boa"),
}
BANNER_RE = re.compile(
    rf"(?<![\w./-])({'|'.join(map(re.escape, BANNER_NAMES))})/(\d[\w.+~-]*)", re.IGNORECASE
)
# These always have three numbers. "Apache/2.4" is a release line, not a version.
THREE_PART = {"apache", "nginx", "openresty", "lighttpd", "openssl", "php"}
COMPONENTS = {cpe: label for label, cpe in BANNER_NAMES.values()}
MYSQL_VERSION = re.compile(r"^\s*Version:\s*(\S+)", re.MULTILINE)
# MariaDB puts 5.5.5- in front of its own version for old MySQL clients.
MARIADB_RE = re.compile(r"^(?:5\.5\.5-)?(\d+(?:\.\d+)+)-MariaDB", re.IGNORECASE)
MSSQL_NUMBER = re.compile(r"^\s*number:\s*(\d+)\.(\d+)\.(\d+)", re.MULTILINE)
MSSQL_PRODUCT = re.compile(r"^\s*Product:\s*(Microsoft SQL Server (\d{4})(?: R2)?)", re.MULTILINE)


@dataclass
class Software:
    """The port's software. cpes[0] is the port's own product when its version is known, else
    the first component with a version, which product and version then name."""

    product: str | None = None
    version: str | None = None
    cpes: list[str] = field(default_factory=list)  # CPE 2.3, every one with an exact version

    @property
    def label(self) -> str:
        """Product and the first version token: 'OpenSSH 8.9p1' from 'OpenSSH 8.9p1 Ubuntu
        ...'. The distro part is kept as a note on the row."""
        version = (self.version or "").split()
        return " ".join(x for x in (self.product, version[0] if version else "") if x)


def upstream_version(text: str | None) -> str | None:
    """The upstream version of an exact version string, without a distro suffix. None for a
    range or anything that is not a version."""
    text = (text or "").strip()
    if RANGE_RE.search(text):
        return None
    match = UPSTREAM_RE.match(text)
    return match.group(0) if match else None


def with_version(cpe: str, version: str) -> str | None:
    """A CPE 2.3 string with its version set."""
    cpe23 = cpe22_to_23(cpe)
    if not cpe23:
        return None
    fields = split23(cpe23)
    fields[5] = re.sub(r"([^A-Za-z0-9_.-])", r"\\\1", version)
    return ":".join(fields)


def component_name(cpe: str) -> str:
    """A name for a CPE that is not the port's own product, such as PHP on Apache httpd."""
    key = vendor_product(cpe) or ""
    return COMPONENTS.get(key) or key.partition(":")[2].replace("_", " ") or "unknown"


def banner_software(*texts: str | None) -> list[tuple[str, str, str]]:
    """(name, version, CPE) for each known product written as "Name/version"."""
    found: dict[str, tuple[str, str, str]] = {}
    for text in texts:
        for match in BANNER_RE.finditer(text or ""):
            name = match.group(1).lower()
            label, key = BANNER_NAMES[name]
            version = upstream_version(match.group(2))
            if version and name in THREE_PART and version.count(".") < 2:
                continue
            cpe = with_version(f"cpe:/a:{key}", version) if version else None
            if version and cpe:
                found.setdefault(key, (label, version, cpe))
    return list(found.values())


def _script_software(port: Port) -> Software | None:
    """Versions that mysql-info and ms-sql-info read. cassandra-info is left out: what it
    calls Version is the Thrift API's version, not Cassandra's release."""
    mysql = port.script("mysql-info")
    match = MYSQL_VERSION.search(mysql.output) if mysql else None
    if match:
        full = match.group(1)
        maria = MARIADB_RE.match(full)
        name, key = ("MariaDB", "mariadb:mariadb") if maria else ("MySQL", "mysql:mysql")
        version = maria.group(1) if maria else upstream_version(full)
        cpe = with_version(f"cpe:/a:{key}", version) if version else None
        if cpe:
            return Software(name, version if maria else full, [cpe])
    mssql = port.script("ms-sql-info")
    number = MSSQL_NUMBER.search(mssql.output) if mssql else None
    if mssql and number:
        major, minor, build = (int(part) for part in number.groups())
        version = f"{major}.{minor}.{build}"
        named = MSSQL_PRODUCT.search(mssql.output)
        versions = [version, *([named.group(2)] if named else [])]
        cpes = [with_version("cpe:/a:microsoft:sql_server", v) for v in versions]
        product = named.group(1) if named else "Microsoft SQL Server"
        return Software(product, version, [c for c in cpes if c])
    return None


def identify(port: Port) -> Software:
    """The software on a port with every CPE that has an exact version."""
    service = port.service
    if not service:
        return _script_software(port) or Software()
    ranged = bool(service.version and RANGE_RE.search(service.version))
    version = upstream_version(service.version)
    own: str | None = None
    cpes: list[str] = []
    seen_product = False
    for cpe in service.cpes:
        cpe23 = cpe22_to_23(cpe)
        if not cpe23:
            continue
        # nmap lists the port's own product first, then its components and the OS.
        first = cpe.startswith(("cpe:/a:", "cpe:2.3:a:")) and not seen_product
        seen_product = seen_product or first
        if first and ranged:
            continue
        known = cpe_version(cpe23)
        if known and RANGE_RE.search(known):
            continue
        if first and not known and version:
            cpe23 = with_version(cpe23, version)
        elif not known:
            continue
        if cpe23 and cpe23 not in cpes:
            cpes.append(cpe23)
            own = own or (cpe23 if first else None)
    if own:
        out = Software(service.product, service.version or cpe_version(own), cpes)
    else:
        out = _script_software(port) or Software(service.product, service.version, cpes)
    # A Server header left in the product, or components nmap names without a CPE:
    # "(Ubuntu) OpenSSL/1.0.2g PHP/7.0.8".
    header = port.script("http-server-header") if not out.cpes else None
    banner = banner_software(
        service.product, service.extrainfo, header.output if header and not ranged else None
    )
    known_products = {vendor_product(c) for c in out.cpes}
    added = [b for b in banner if vendor_product(b[2]) not in known_products]
    if own or not added:
        out.cpes += [cpe for _name, _version, cpe in added]
    else:
        out.product, out.version, _cpe = added[0]
        out.cpes = [cpe for _name, _version, cpe in added] + out.cpes
    if out.cpes and not own and not added and vendor_product(out.cpes[0]) in COMPONENTS:
        # Only a component of the port's product has a version: name that component.
        out.product, out.version = component_name(out.cpes[0]), cpe_version(out.cpes[0])
    return out


def distro_hint(port: Port) -> str | None:
    """The distro a version string names: "Ubuntu", "deb12u3", "el8"."""
    if not port.service:
        return None
    parts = [port.service.version, port.service.extrainfo, port.service.product]
    for script_id in ("http-server-header", "mysql-info"):
        script = port.script(script_id)
        if script:
            parts.append(script.output)
    match = DISTRO_RE.search(" ".join(x for x in parts if x))
    return match.group(0) if match else None


def distro_name(hint: str) -> str:
    """The distro as Fix names it: "Ubuntu's", or "the distro's" for a build tag alone."""
    lowered = hint.lower()
    if "ubuntu" in lowered:
        return "Ubuntu's"
    if lowered.startswith("deb"):
        return "Debian's"
    if re.fullmatch(r"el\d+", lowered):
        return "the distro's"
    return f"{hint}'s"
