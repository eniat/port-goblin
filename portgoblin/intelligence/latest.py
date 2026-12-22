"""A product's latest release from the source that publishes it: endoflife.date for most,
the project's own GitHub release tags or a checked release for those listed in
latest_sources.toml. Read live at each scan (cached for the cache TTL).

A source that does not answer gives Unknown with the source named, never an older or a
guessed value. Pre-releases are never latest."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass

from portgoblin.core import datafiles
from portgoblin.intelligence.cache import Fetcher, FetchError, JsonCache, fetch_json
from portgoblin.intelligence.eol import EolIndex, is_prerelease
from portgoblin.intelligence.nvd import vendor_product

GITHUB = "https://api.github.com/repos"
ENDOFLIFE = "endoflife.date"
# GitHub lists tags by name, 100 a page, so a project's newest tags can be several pages in
# (OpenSSH's V_10_* sort after V_1_*). Every page is read, up to this many.
MAX_TAG_PAGES = 30


@dataclass
class Latest:
    """Where a product's latest release came from, and what it is."""

    version: str | None
    date: str | None = None
    source: str | None = None  # "endoflife.date", "GitHub owner/repo", a URL; None: no source
    default: bool = False  # True for endoflife.date, the default source
    at_least: bool = False  # a release known to exist, not necessarily the newest
    successor: str | None = None  # the product that replaced this one
    note: str = ""
    error: str | None = None  # the source did not answer
    page: str | None = None  # where to get it: an official page, never a guessed one

    @property
    def value(self) -> str:
        """The latest version alone, as the Markdown Latest version column shows it."""
        if self.successor:
            return f"Replaced by {self.successor}"
        if self.version and self.at_least:
            return f"{self.version} or later"
        return self.version or "Unknown"

    def cell(self) -> str:
        """The Vulnerable versions Latest cell: the version with its date and source."""
        if self.error:
            return f"Unknown ({self.source}: {self.error})"
        if not self.source:
            return "Unknown (no release source)"
        if self.successor:
            return f"Replaced by {self.successor}"
        if not self.version:
            return f"Unknown ({self.note or self.source})"
        where = ", ".join(x for x in (self.date, self.source) if x)
        return f"{self.value} ({where})"


def version_key(version: str) -> tuple:
    """A sort key in the vendor's own format: 9.6p1 < 9.9p1 < 10.6p2, 1.3.9 < 1.3.9g. Only the
    first word counts, so a distro suffix (8.9p1 Ubuntu-3ubuntu0.10) does not."""
    first = (version or "").split()[0] if (version or "").split() else ""
    first = re.split(r"[-+~]", first, maxsplit=1)[0]
    parts = re.findall(r"\d+|[A-Za-z]+", first)
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in parts)


def outdated(installed: str | None, latest: Latest) -> bool | None:
    """True when a newer release exists, False when the installed one is the latest, None
    when that cannot be said. Upstream only: a distro package may carry the fixes."""
    if latest.successor:
        return True
    if not installed or not latest.version or not version_key(installed):
        return None
    if latest.at_least:
        return True if version_key(installed) < version_key(latest.version) else None
    return version_key(installed) < version_key(latest.version)


def _format(template: str, match: re.Match) -> str:
    return re.sub(r"\{(\d+)\}", lambda m: match.group(int(m.group(1))) or "", template)


class LatestLookup:
    def __init__(
        self,
        cache: JsonCache,
        timeout: float = 30,
        fetch: Fetcher = fetch_json,
        token: str | None = None,
        sources: Callable[[], dict[str, dict]] = datafiles.latest_sources,
    ) -> None:
        self.cache = cache
        self.timeout = timeout
        self.fetch = fetch
        # Optional, for GitHub's higher rate limit. Only ever sent to api.github.com.
        self._token = token if token is not None else os.environ.get("GITHUB_TOKEN") or None
        self.sources = sources

    def entry(self, cpe: str) -> dict | None:
        key = vendor_product(cpe)
        return self.sources().get(key.lower()) if key else None

    def lookup(self, cpes: list[str], eol: EolIndex | None) -> Latest:
        """The latest release of the product the first CPE names (the port's own product,
        never a component such as PHP or OpenSSL on a web server). Later CPEs are only
        aliases of the same product, such as the vendor NVD lists it under."""
        primary = cpes[0]
        entry = self.entry(primary)
        if entry is None:
            entry = next((self.entry(c) for c in cpes[1:] if self.entry(c)), None)
        found = self._lookup(cpes, entry, eol)
        found.page = self.page(entry, found)
        return found

    @staticmethod
    def page(entry: dict | None, found: Latest) -> str | None:
        """Where to get the latest release: the entry's download page, else the project's
        GitHub releases, else the page endoflife.date gives for the release. None without
        one of these: a link is never guessed."""
        if entry and entry.get("download"):
            return str(entry["download"])
        if entry and entry.get("github"):
            # Only a release has a date. A project that only tags has an empty releases page.
            listing = "releases" if found.date or found.error else "tags"
            return f"https://github.com/{entry['github']}/{listing}"
        return found.page

    def _lookup(self, cpes: list[str], entry: dict | None, eol: EolIndex | None) -> Latest:
        note = (entry or {}).get("note", "")
        if entry and entry.get("none"):
            return Latest(None, source="none", note=note)
        if entry and entry.get("at_least"):
            return Latest(
                str(entry["at_least"]),
                date=f"checked {entry['checked']}",
                source=str(entry["url"]),
                at_least=True,
                note=note,
            )
        if entry and entry.get("successor"):
            return Latest(None, source="latest_sources", successor=entry["successor"], note=note)
        if entry and entry.get("github"):
            return self.github(entry, note)
        if eol is None:
            return Latest(None, source=ENDOFLIFE, default=True, error="did not answer", note=note)
        if entry and entry.get("endoflife"):
            found = eol.latest_of(entry["endoflife"])
        else:
            found = next((f for f in (eol.latest_for(c) for c in cpes) if f), None)
        if not found:
            return Latest(None)
        name, version, date = found
        return Latest(version, date, ENDOFLIFE, default=True, note=note, page=eol.link_of(name))

    def github(self, entry: dict, note: str = "") -> Latest:
        repo = str(entry["github"])
        source = f"GitHub {repo}"
        cached = self.cache.get("latest-github", f"{repo} {entry['tag']} {entry['version']}")
        if cached is not None:
            return Latest(cached.get("version"), cached.get("date"), source, note=note)
        try:
            version, date = self._github(repo, re.compile(entry["tag"]), entry["version"])
        except FetchError as exc:
            reason = "not found (moved or removed)" if exc.status == 404 else str(exc)
            return Latest(None, source=source, error=reason, note=note)
        if version is None:
            return Latest(None, source=source, error="no release tag matched", note=note)
        self.cache.set(
            "latest-github",
            f"{repo} {entry['tag']} {entry['version']}",
            {"version": version, "date": date},
        )
        return Latest(version, date, source, note=note)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _github(
        self, repo: str, pattern: re.Pattern, template: str
    ) -> tuple[str | None, str | None]:
        """(version, date) of the newest release, else of the highest stable version tag."""
        try:
            release = self.fetch(f"{GITHUB}/{repo}/releases/latest", self.timeout, self._headers())
        except FetchError as exc:
            if exc.status != 404:  # 404: no release published, so read the tags
                raise
            release = None
        if isinstance(release, dict) and not release.get("prerelease") and not release.get("draft"):
            match = pattern.match(str(release.get("tag_name") or ""))
            if match:
                version = _format(template, match)
                if not is_prerelease(version):
                    return version, (str(release.get("published_at") or "")[:10] or None)
        found: list[str] = []
        for page in range(1, MAX_TAG_PAGES + 1):
            tags = self.fetch(
                f"{GITHUB}/{repo}/tags?per_page=100&page={page}", self.timeout, self._headers()
            )
            if not isinstance(tags, list):
                break
            for tag in tags:
                match = pattern.match(str((tag or {}).get("name") or ""))
                if match:
                    version = _format(template, match)
                    if not is_prerelease(version):
                        found.append(version)
            if len(tags) < 100:
                break
        if not found:
            return None, None
        return max(found, key=version_key), None
