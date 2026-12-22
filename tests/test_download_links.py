"""The Fix line of VER and EOL findings: what to move to and where to get it, with each kind
of link, and the "Outdated services" finding. HTTP is mocked."""

import asyncio
import re

import pytest
from test_intel import eol_index, sources
from test_latest import lookup

from portgoblin.analysis.versions import VersionIntel, fix_line, latest_label
from portgoblin.core import datafiles
from portgoblin.core.models import Host, Port, Report, ScanResult, Service, Status
from portgoblin.intelligence.cache import FetchError
from portgoblin.intelligence.eol import EolIndex
from portgoblin.intelligence.latest import Latest
from portgoblin.intelligence.nvd import CpeResult
from portgoblin.output import export, terminal

APACHE = {"apache/httpd/releases/latest": FetchError("HTTP 404", 404)}
APACHE["apache/httpd/tags?per_page=100&page=1"] = [{"name": "2.4.72"}]


class NoCves:
    has_key = False

    def lookup(self, cpe, cache_only=False):
        return CpeResult(cpe=cpe, queried=cpe)


def service(product, version, cpe, extrainfo=None, number=80):
    return Port(
        protocol="tcp",
        portid=number,
        state="open",
        service=Service(
            name="http", product=product, version=version, extrainfo=extrainfo, cpes=[cpe]
        ),
    )


def analyse(tmp_path, *ports, answers=None, eol=eol_index, table=None):
    src = sources(tmp_path)
    src.nvd = NoCves()
    src.eol = eol
    src.latest, _ = lookup(tmp_path / "gh", answers or {})
    if table is not None:
        src.latest.sources = lambda: table
    host = Host(address="10.0.0.5", status="up", status_reason="syn-ack", ports=list(ports))
    return asyncio.run(VersionIntel(src).run(ScanResult(hosts={"10.0.0.5": host})))


def fix(result, title):
    return next(f for f in result.findings if f.title.startswith(title)).remediation


# One test per kind of link


def test_download_key(tmp_path):
    apache = service("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41")
    assert "Apache httpd: upgrade to 2.4.72 or later: https://httpd.apache.org/download.cgi" in fix(
        analyse(tmp_path, apache, answers=APACHE), "Outdated services"
    )


def test_github_releases_page_when_there_is_no_download_key(tmp_path):
    table = {"acme:thing": {"github": "acme/thing", "tag": r"^v(.+)$", "version": "{1}"}}
    answers = {
        "acme/thing/releases/latest": {"tag_name": "v2.0.0", "published_at": "2026-01-01T00:00:00Z"}
    }
    thing = service("Acme Thing", "1.0.0", "cpe:/a:acme:thing:1.0.0")
    text = fix(analyse(tmp_path, thing, answers=answers, table=table), "Outdated services")
    assert "Acme Thing: upgrade to 2.0.0 or later: https://github.com/acme/thing/releases" in text


def test_endoflife_date_link_when_there_is_nothing_else(tmp_path):
    redis = service("Redis key-value store", "7.0.15", "cpe:/a:redis:redis:7.0.15")
    text = fix(analyse(tmp_path, redis, table={}), "End-of-life software")
    link = "https://raw.githubusercontent.com/redis/redis/8.12/00-RELEASENOTES"
    assert f"upgrade to 8.12.0 or later: {link}" in text


def test_no_link_is_never_guessed(tmp_path):
    products = [
        {
            "name": "thing",
            "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:acme:thing"}],
            "releases": [
                {"name": "2", "latest": {"name": "2.9.1"}},
                {"name": "1", "isEol": True, "eolFrom": "2020-01-01", "latest": {"name": "1.9"}},
            ],
        }
    ]
    thing = service("Acme Thing", "1.0", "cpe:/a:acme:thing:1.0")
    result = analyse(tmp_path, thing, eol=lambda: EolIndex(products), table={})
    text = fix(result, "End-of-life software")
    assert "Acme Thing: upgrade to 2.9.1 or later\n" in text and "http" not in text


def test_a_distro_build_says_the_distro_s_package_first(tmp_path):
    apache = service("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41", "(Ubuntu)")
    text = fix(analyse(tmp_path, apache, answers=APACHE), "Outdated services")
    first, second = text.index("install Ubuntu's current package first"), text.index("https://")
    assert first < second
    assert "else upgrade to 2.4.72 or later: https://httpd.apache.org/download.cgi" in text


def test_a_project_that_only_tags_gets_its_tags_page(tmp_path):
    table = {"acme:thing": {"github": "acme/thing", "tag": r"^v(.+)$", "version": "{1}"}}
    found, _ = lookup(tmp_path, {"acme/thing/tags?per_page=100&page=1": [{"name": "v2.0.0"}]})
    found.sources = lambda: table
    latest = found.lookup(["cpe:2.3:a:acme:thing:1.0.0:*:*:*:*:*:*:*"], None)
    assert latest.page == "https://github.com/acme/thing/tags"  # its releases page is empty


# What to move to


def test_a_supported_line_gives_its_own_latest_and_the_newest():
    latest = Latest("8.6.1", page="https://www.php.net/downloads")
    assert fix_line("PHP", "8.4.3", latest, ("8.4", "8.4.28")) == (
        "PHP: upgrade to 8.4.28 (latest of the 8.4 line) or 8.6.1 (newest): "
        "https://www.php.net/downloads"
    )
    # Already on the line's latest: only the newest is left to say.
    assert fix_line("PHP", "8.4.28", latest, ("8.4", "8.4.28")).startswith(
        "PHP: upgrade to 8.6.1 or later"
    )


def test_an_unknown_latest_still_gives_the_page():
    assert fix_line("nginx", "1.18.0", Latest(None, page="https://nginx.org/en/download.html")) == (
        "nginx: upgrade to the latest release: https://nginx.org/en/download.html"
    )


# The data file


def test_a_download_key_alone_keeps_endoflife_date_as_the_source(tmp_path):
    entry = datafiles.latest_sources()["samba:samba"]
    assert list(entry) == ["download"]
    found, fake = lookup(tmp_path, {})
    latest = found.lookup(["cpe:2.3:a:samba:samba:4.3.11:*:*:*:*:*:*:*"], eol_index())
    assert latest.source == "endoflife.date" and latest.version == "4.25.1"
    assert latest.page == "https://www.samba.org/samba/download/"
    assert fake.calls == []


@pytest.mark.parametrize("address", ["httpd.apache.org", "ftp://example.com/", "https://a b"])
def test_a_download_that_is_not_a_web_address_is_refused(address):
    with pytest.raises(ValueError, match="download"):
        datafiles.validate_latest_sources(f'["a:b"]\ndownload = "{address}"\n')


def test_an_updated_copy_from_before_download_keys_gets_the_bundled_ones(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    datafiles.latest_sources.cache_clear()
    copy = datafiles.user_copy(datafiles.LATEST_SOURCES)
    copy.parent.mkdir(parents=True)
    copy.write_text('["php:php"]\nendoflife = "php"\n')
    entries = datafiles.latest_sources()
    datafiles.latest_sources.cache_clear()
    assert entries["php:php"] == {
        "endoflife": "php",
        "download": "https://www.php.net/downloads",
    }
    assert "download" in entries["samba:samba"]


# Outdated services


def test_outdated_services_is_one_finding_for_what_has_no_other(tmp_path):
    old = service("Redis key-value store", "7.0.15", "cpe:/a:redis:redis:7.0.15", number=6379)
    apache = service("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41")
    current = service("Apache httpd", "2.4.72", "cpe:/a:apache:http_server:2.4.72", number=81)
    result = analyse(tmp_path, apache, current, old, answers=APACHE)
    (found,) = [f for f in result.findings if f.title == "Outdated services"]
    assert found.status is Status.MANUAL_CHECK
    # Redis has an EOL finding of its own and port 81 is current.
    assert found.hosts == ["10.0.0.5:80"]
    assert "backport fixes without changing the version" in found.why_it_matters
    key = export.stable_key(found.prefix, found.check, found.title, found.status)
    assert key == "version-intelligence/outdated-services"


# Where links may be


def report_with_links(tmp_path):
    ports = [
        service("Apache httpd", "2.4.41", "cpe:/a:apache:http_server:2.4.41", "(Ubuntu)"),
        service("Redis key-value store", "7.0.15", "cpe:/a:redis:redis:7.0.15", number=6379),
    ]
    result = analyse(tmp_path, *ports, answers=APACHE)
    host = Host(address="10.0.0.5", status="up", status_reason="syn-ack", ports=ports)
    return Report(
        source="import",
        scan=ScanResult(hosts={"10.0.0.5": host}),
        findings=result.findings,
        intel_run=True,
        version_rows=result.rows,
    )


def test_links_stay_out_of_the_table_and_the_latest_column(tmp_path):
    report = report_with_links(tmp_path)
    for row in report.version_rows:
        assert "://" not in latest_label(row)
    for finding in report.findings:
        assert "://" not in (finding.markdown or "")


@pytest.mark.parametrize("width", [40, 60, 80, 120])
def test_a_link_is_never_split_across_lines(tmp_path, width):
    report = report_with_links(tmp_path)
    links = {u for f in report.findings for u in re.findall(r"https?://\S+", f.remediation or "")}
    assert len(links) == 2
    text = terminal.report_text(report, width=width)
    for link in links:
        assert link in text, (width, link)
    # The same in the layout for several hosts.
    second = report.scan.hosts["10.0.0.5"].model_copy(deep=True, update={"address": "10.0.0.6"})
    report.scan.hosts["10.0.0.6"] = second
    text = terminal.report_text(report, width=width)
    for link in links:
        assert link in text, (width, link)


def test_a_link_in_html_is_clickable_and_does_not_wrap(tmp_path):
    page = export.to_html(report_with_links(tmp_path))
    link = "https://httpd.apache.org/download.cgi"
    assert f'href="{link}"' in page and f">{link}</a>" in page
    assert ".why a { white-space: nowrap; }" in page
