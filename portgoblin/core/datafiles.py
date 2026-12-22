"""Data files that ship with PortGoblin: the copy from `portgoblin update` if there is one,
else the bundled copy. An updated copy is only written after it validates."""

from __future__ import annotations

import re
import tomllib
from functools import lru_cache
from pathlib import Path

from portgoblin.core.config import data_dir

BUNDLED = Path(__file__).resolve().parent.parent / "data"
LATEST_SOURCES = "latest_sources.toml"
KINDS = ("endoflife", "github", "at_least", "successor", "none")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
URL = re.compile(r"^https?://[^\s/]+(/\S*)?$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def user_copy(name: str) -> Path:
    return data_dir() / "data" / name


def path(name: str) -> Path:
    user = user_copy(name)
    return user if user.exists() else BUNDLED / name


def origin(name: str) -> str:
    return "updated" if user_copy(name).exists() else "bundled"


def validate_latest_sources(text: str) -> dict[str, dict]:
    """The entries of latest_sources.toml, or ValueError naming the first bad one."""
    data = tomllib.loads(text)
    for key, entry in data.items():
        if not isinstance(entry, dict) or ":" not in key:
            raise ValueError(f"{key}: not a vendor:product entry")
        kinds = [k for k in KINDS if k in entry]
        # An entry with only a download page still reads its latest from endoflife.date.
        if len(kinds) > 1 or (not kinds and "download" not in entry):
            raise ValueError(f"{key}: needs exactly one of {', '.join(KINDS)}, has {kinds}")
        kind = kinds[0] if kinds else None
        if "download" in entry and not URL.match(str(entry["download"])):
            raise ValueError(f"{key}: download must be a web address")
        if kind == "github":
            if not REPO.match(str(entry["github"])):
                raise ValueError(f"{key}: github must be owner/repo")
            if not entry.get("tag") or not entry.get("version"):
                raise ValueError(f"{key}: a github entry needs tag and version")
            pattern = re.compile(entry["tag"])
            groups = {int(n) for n in re.findall(r"\{(\d+)\}", entry["version"])}
            if not groups or max(groups) > pattern.groups:
                raise ValueError(f"{key}: version uses groups the tag pattern does not have")
        if kind == "at_least" and (
            not entry.get("url") or not DATE.match(str(entry.get("checked", "")))
        ):
            raise ValueError(f"{key}: an at_least entry needs url and checked (YYYY-MM-DD)")
        if kind == "none" and entry["none"] is not True:
            raise ValueError(f"{key}: none must be true")
        unknown = set(entry) - {*KINDS, "tag", "version", "url", "checked", "note", "download"}
        if unknown:
            raise ValueError(f"{key}: unknown fields {sorted(unknown)}")
    return data


def _with_downloads(entries: dict[str, dict], bundled: dict[str, dict]) -> dict[str, dict]:
    """An updated copy from before 0.1.4 has no download pages: take the bundled ones."""
    if any("download" in entry for entry in entries.values()):
        return entries
    for key, entry in bundled.items():
        if "download" in entry:
            entries.setdefault(key, {}).setdefault("download", entry["download"])
    return entries


@lru_cache(maxsize=1)
def latest_sources() -> dict[str, dict]:
    """The updated copy if it validates, else the bundled one."""
    bundled = validate_latest_sources((BUNDLED / LATEST_SOURCES).read_text("utf-8"))
    user = user_copy(LATEST_SOURCES)
    if user.exists():
        try:
            return _with_downloads(validate_latest_sources(user.read_text("utf-8")), bundled)
        except (OSError, ValueError):
            pass
    return bundled
