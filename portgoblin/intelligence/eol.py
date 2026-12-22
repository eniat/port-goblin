"""End of life from endoflife.date (API v1, /products/full).

Products are matched by the CPE identifiers endoflife.date publishes (293 of 490 products
had one when this was written), plus aliases in the config for products whose CPE there
differs from nmap's (for example nmap's igor_sysoev:nginx). Versions are matched to a
release cycle by prefix: 1.0.2k is in cycle 1.0.2, 2.4.41 in 2.4.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, date, datetime

from portgoblin.core import datafiles
from portgoblin.intelligence.cache import Fetcher, FetchError, JsonCache, fetch_json
from portgoblin.intelligence.nvd import vendor_product

EOL_URL = "https://endoflife.date/api/v1/products/full"
# rc, beta, alpha, dev and nightly builds, and short forms such as 4.0b1 or 2.0a3.
PRERELEASE = re.compile(
    r"(?i)(?:rc|beta|alpha|dev|nightly|preview|snapshot)\d*\b|-pre\b|(?<=\d)[ab]\d+$"
)


def is_prerelease(version: str) -> bool:
    return bool(PRERELEASE.search(str(version)))


@dataclass
class EolResult:
    product: str
    label: str
    cycle: str
    eol_from: str | None
    is_eol: bool
    latest: str | None
    link: str
    product_latest: str | None = None  # the newest release of the product, any cycle
    latest_link: str | None = None  # the page endoflife.date gives for that newest release


class EolIndex:
    def __init__(self, products: list[dict], aliases: dict[str, str] | None = None) -> None:
        self.stale = False  # True when endoflife.date did not answer and a cached copy is used
        self.products = {p["name"]: p for p in products if p.get("name")}
        self.by_cpe: dict[str, str] = {}
        for product in products:
            for identifier in product.get("identifiers", []):
                if identifier.get("type") == "cpe":
                    key = vendor_product(identifier.get("id", ""))
                    if key:
                        self.by_cpe.setdefault(key.lower(), product["name"])
        for key, name in (aliases or {}).items():
            if name in self.products:
                self.by_cpe.setdefault(key.lower(), name)
        # latest_sources.toml: CPEs nmap names differently from endoflife.date.
        for key, entry in datafiles.latest_sources().items():
            listed = entry.get("endoflife")
            if listed and listed in self.products:
                self.by_cpe.setdefault(key.lower(), listed)

    def product_for(self, cpe: str) -> str | None:
        key = vendor_product(cpe)
        return self.by_cpe.get(key.lower()) if key else None

    @staticmethod
    def cycle_for(releases: list[dict], version: str) -> dict | None:
        best = None
        for release in releases:
            name = str(release.get("name", ""))
            if not name:
                continue
            matches = version == name or (
                version.startswith(name) and not version[len(name)].isdigit()
            )
            if matches and (best is None or len(name) > len(best["name"])):
                best = release
        return best

    def check(self, cpe: str, version: str, today: date | None = None) -> EolResult | None:
        name = self.product_for(cpe)
        if not name:
            return None
        product = self.products[name]
        release = self.cycle_for(product.get("releases", []), version)
        if not release:
            return None
        today = today or datetime.now(UTC).date()
        eol_from = release.get("eolFrom")
        is_eol = bool(release.get("isEol"))
        if not is_eol and eol_from and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(eol_from)):
            is_eol = date.fromisoformat(eol_from) <= today
        latest = (release.get("latest") or {}).get("name")
        link = (product.get("links") or {}).get("html") or f"https://endoflife.date/{name}"
        return EolResult(
            name,
            product.get("label", name),
            str(release["name"]),
            eol_from,
            is_eol,
            latest,
            link,
            self.newest(product.get("releases", [])),
            self.newest_link(product.get("releases", [])),
        )

    @staticmethod
    def newest(releases: list[dict]) -> str | None:
        found = EolIndex.newest_release(releases)
        return found[0] if found else None

    @staticmethod
    def newest_release(releases: list[dict]) -> tuple[str, str | None] | None:
        """(version, date) of the newest stable release: the latest release of the newest
        release line, by release date. A line whose latest is a pre-release is skipped."""
        latest = EolIndex._newest(releases)
        if not latest:
            return None
        return str(latest["name"]), (str(latest.get("date") or "")[:10] or None)

    @staticmethod
    def newest_link(releases: list[dict]) -> str | None:
        """The page endoflife.date gives for the newest stable release, if any."""
        link = str((EolIndex._newest(releases) or {}).get("link") or "")
        return link if link.startswith(("https://", "http://")) else None

    @staticmethod
    def _newest(releases: list[dict]) -> dict | None:
        stable = [
            r
            for r in releases
            if (r.get("latest") or {}).get("name") and not is_prerelease(r["latest"]["name"])
        ]
        if not stable:
            return None
        return max(stable, key=lambda r: str(r.get("releaseDate") or ""))["latest"]

    def latest_for(self, cpe: str) -> tuple[str, str | None, str | None] | None:
        """(product name, version, date) for a CPE's product, whatever line is installed."""
        name = self.product_for(cpe)
        return self.latest_of(name) if name else None

    def latest_of(self, name: str) -> tuple[str, str | None, str | None] | None:
        product = self.products.get(name)
        if not product:
            return None
        found = self.newest_release(product.get("releases", []))
        return (name, *found) if found else (name, None, None)

    def link_of(self, name: str) -> str | None:
        """The page endoflife.date gives for a product's newest release."""
        return self.newest_link(self.products.get(name, {}).get("releases", []))


def load_eol(
    cache: JsonCache,
    aliases: dict[str, str],
    timeout: float = 30,
    fetch: Fetcher = fetch_json,
    refresh: bool = False,
) -> EolIndex:
    """The cached list if fresh, else endoflife.date. Falls back to a stale copy if offline."""
    payload = None if refresh else cache.get("eol", EOL_URL)
    stale = False
    if payload is None:
        try:
            payload = fetch(EOL_URL, timeout, None)
        except FetchError:
            payload = cache.get("eol", EOL_URL, allow_stale=True)
            if payload is None:
                raise
            stale = True
        else:
            cache.set("eol", EOL_URL, payload)
    index = EolIndex(payload.get("result", []), aliases)
    index.stale = stale
    return index
