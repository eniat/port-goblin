"""One finding per problem: titles that do not depend on how many problems a port has, one level
rule, all the Why and Fix text kept, and findings with one cause joined."""

import json
import re
from collections import Counter
from pathlib import Path

import pytest
from shared_lab import A, B, lab_report, version_rows

from portgoblin.analysis import compare as comparing
from portgoblin.analysis.external import (
    FIREWALL_FIX,
    REACHABLE,
    SAME_AS_EXPOSED,
    exposure_findings,
    join_exposures,
)
from portgoblin.analysis.renamed import TITLES, renamed
from portgoblin.checks.base import Problem, grouped_finding
from portgoblin.core.models import Finding, Status, group_findings, merge_lines, named
from portgoblin.output import export, terminal

OLD = Path(__file__).parent / "fixtures" / "compare" / "0.1.4.json"
ADMIN = "Remote administration service exposed to the internet"
JAVA = "Java RMI or AJP service exposed to the internet"


def in_json(report):
    """{(title, target): finding} from --json."""
    doc = json.loads(export.to_json(report))
    found = [f for t in doc["targets"] for m in t["modules"] for f in m["findings"]]
    out = {(f["title"], f["affected_url"]): f for f in found}
    assert len(out) == len(found), "a title is on one port twice"
    return out


def titles_on(report, target):
    return {title for title, where in in_json(report) if where == target}


def flat(text):
    return re.sub(r"\s+", " ", text)


def outputs(report, tmp_path):
    """The terminal, --save and --html text, with the line breaks of each layout taken out."""
    console = terminal.make_console()
    console.width = 200
    with console.capture() as captured:
        terminal.render_report(console, report)
    saved = tmp_path / "report.txt"
    terminal.save_report(saved, report)
    page = re.sub(r"<[^>]+>", " ", export.to_html(report)).replace("&#x27;", "'")
    shown = re.sub(r"\x1b\[[0-9;]*m", "", captured.get())
    return {"terminal": flat(shown), "save": flat(saved.read_text()), "html": flat(page)}


# Every merge, on one host with several ports and on two hosts

ONE_HOST = [
    ("Legacy SSL or TLS protocols offered", {443: "high", 8443: "low"}),
    ("Weak TLS cipher suites offered", {443: "medium", 8443: "medium", 9443: "info"}),
    ("Weak TLS certificate key or signature", {8443: "medium", 9443: "medium"}),
    ("Weak SSH algorithms offered", {22: "low", 2222: "medium"}),
    ("SMB signing weaknesses", {445: "medium"}),
    ("SMB shares listed without a password", {445: "high"}),
    ("NTLM discloses host and domain names", {80: "info", 3389: "info"}),
    ("Telnet exposed", {23: "medium", 2323: "medium"}),
    ("IPMI exposed", {623: "medium"}),
    ("Java RMI or AJP exposed", {1099: "medium"}),
    ("Edge device identified", {4444: "info"}),
    ("Edge device version not known", {4443: "manual_check"}),
    ("End-of-life software", {6379: "medium"}),
]
TWO_HOSTS = [
    ("Legacy SSL or TLS protocols offered", {443: "low"}),
    ("Weak TLS cipher suites offered", {443: "medium"}),
    ("SMB signing weaknesses", {445: "medium"}),
    ("SMB null or guest session accepted", {445: "low"}),
    ("Telnet exposed", {23: "medium"}),
    ("End-of-life software", {80: "medium", 6379: "medium"}),
]


@pytest.mark.parametrize("addresses", [(A,), (A, B)])
def test_each_merge_is_one_finding_in_every_output(addresses, tmp_path):
    report = lab_report(addresses)
    found = in_json(report)
    shown = outputs(report, tmp_path)
    expected = {(title, A): ports for title, ports in ONE_HOST}
    if B in addresses:
        expected |= {(title, B): ports for title, ports in TWO_HOSTS}
    for (title, address), ports in expected.items():
        levels = {
            f["port"]: f["status"] for (t, w), f in found.items() if t == title and address in w
        }
        assert levels == ports, title
        ids = {f["finding_id"] for (t, _w), f in found.items() if t == title}
        assert len(ids) == 1, title
        for name, text in shown.items():
            assert f"{ids.copy().pop()} {title}" in text, (name, title)
    # Nothing is on the page under two IDs, and no old title is left as a title.
    titles = {f["title"]: f["finding_id"] for f in found.values()}
    assert len(set(titles.values())) == len(titles)
    for title in titles:
        assert not any(old.fullmatch(title) for _prefix, old, _new in TITLES), title


@pytest.mark.parametrize("addresses", [(A,), (A, B)])
def test_why_and_fix_cover_every_problem_listed(addresses, tmp_path):
    """443 has RC4 and no forward secrecy, 8443 has 3DES and MD5."""
    for name, text in outputs(lab_report(addresses), tmp_path).items():
        for why in (
            "RC4 has keystream biases",
            "Without forward secrecy, a stolen server key",
            "3DES are open to SWEET32",
            "MD5 is a broken hash and should not protect message integrity",
            "Remove the weak suites",
            "Offer ECDHE suites or TLS 1.3",
            "SSLv3 is broken (POODLE)",
            "TLS 1.0 is deprecated (RFC 8996)",
            "Keys under 2048 bits are below",
            "SHA-1 signatures can be forged",
            "CBC mode in SSH has known",
            "RC4 has known keystream biases",
        ):
            assert why in text, (name, why)


def test_the_merged_text_names_the_problems_and_never_numbers_them():
    (weak,) = [
        f
        for f in group_findings(lab_report((A,)).findings)
        if f.title == "Weak TLS cipher suites offered"
    ]
    lines = weak.why_it_matters.splitlines()
    problems = re.findall(r"\d+\. [A-Z]+ (.+?): ", weak.observed)
    assert len(set(problems)) == 4
    for problem in problems:
        assert any(line.startswith(f"{problem}: ") for line in lines), problem
        assert sum(problem in line.split(": ")[0] for line in lines) == 1
        assert problem in weak.remediation
    assert not re.search(r"^\d+\. ", weak.why_it_matters + "\n" + weak.remediation, re.MULTILINE)
    # nmap graded each port on its own, so each rating says which port it is for.
    assert f"Rating on {A}:443: nmap ssl-enum-ciphers least strength C" in weak.why_it_matters
    assert f"Rating on {A}:8443: nmap ssl-enum-ciphers least strength D" in weak.why_it_matters


def test_the_level_is_shown_per_port_only_when_levels_differ():
    text = flat(terminal.report_text(lab_report((A,)), width=200))
    assert f"{A}:443 (HIGH), {A}:8443 (LOW) Observed" in text
    assert f"{A}:8443, {A}:9443 Observed" in text  # both MEDIUM
    two = flat(terminal.report_text(lab_report(), width=200))
    assert "2 hosts at LOW, same result Observed 1. LOW TLS 1.0 offered" in two


def test_ports_of_one_host_with_the_same_result_are_not_counted_as_hosts():
    report = lab_report()
    finding = next(f for f in report.findings if f.title == "Telnet exposed")
    other = finding.model_copy(update={"hosts": [f"{B}:23"], "observed": f"{B}:23: BusyBox"})
    same = finding.model_copy(
        update={
            "hosts": [f"{A}:23", f"{A}:2323"],
            "observed": f"{A}:23: Linux telnetd\n{A}:2323: Linux telnetd",
        }
    )
    text = flat(terminal.report_text(report.model_copy(update={"findings": [same, other]})))
    assert "1 host, 2 services, same result Observed Linux telnetd" in text


@pytest.mark.parametrize("addresses", [(A,), (A, B)])
def test_a_finding_is_counted_once_at_its_worst_level(addresses):
    doc = export.document(lab_report(addresses))
    target = doc["targets"][0]
    levels: dict[str, list[Status]] = {}
    for module in target["modules"]:
        for item in module["findings"]:
            levels.setdefault(item["finding_id"], []).append(Status(item["status"]))
    order = [Status(s) for s in doc["levels"]]
    worst = Counter(min(found, key=order.index).value for found in levels.values())
    assert target["counts"] == dict(worst)


def test_ok_and_not_assessed_stay_apart_from_a_finding():
    def item(status):
        return Finding(
            prefix="TLS",
            check="tls",
            title="Legacy SSL or TLS protocols offered",
            status=status,
            hosts=[f"{A}:{443 + len(status.value)}"],
            why_it_matters="why",
        )

    grouped = group_findings(
        [item(Status.LOW), item(Status.OK), item(Status.NOT_ASSESSED), item(Status.HIGH)]
    )
    assert [f.status for f in grouped] == [Status.HIGH, Status.OK, Status.NOT_ASSESSED]


@pytest.mark.parametrize("addresses", [(A,), (A, B)])
def test_observed_lines_start_with_host_and_port(addresses):
    """Continuation lines are indented. Every other line names a host and port."""
    for item in group_findings(lab_report(addresses).findings):
        for line in (item.observed or "").splitlines():
            if not line.startswith("  "):
                assert re.match(r"203\.0\.113\.1[01]:\d+(/udp)?: ", line), line
                assert line.split(": ")[0].removesuffix("/udp") in {
                    h.removesuffix("/udp") for h in item.hosts
                }


# Text merging


def test_named_and_merged_lines():
    assert named([("a", "x"), ("b", "x")]) == "x"
    assert named([("a", "x"), ("b", "y"), ("c", "x")]) == "a, c: x\nb: y"
    assert merge_lines(["one\nend", "two\nend"]) == "one\ntwo\nend"
    assert merge_lines(["one\nend", "one\nend"]) == "one\nend"
    assert merge_lines(["one", "two\none"]) == "two\none"
    assert merge_lines(["", "one"]) == "one"


def test_two_different_edge_devices_keep_their_fix():
    def device(name, number):
        return Finding(
            prefix="EDGE",
            check="edge-device",
            title="Edge device identified",
            status=Status.INFO,
            hosts=[f"{A}:{number}"],
            observed=f"{A}:{number}: {name}: title",
            why_it_matters="why",
            remediation=f"{name}: follow https://example.org/{name}",
        )

    for ports in ((443, 8443), (443, 443)):  # two ports, then two devices behind one port
        devices = [device(n, p) for n, p in zip(("one", "two"), ports, strict=True)]
        (merged,) = group_findings(devices)
        report = lab_report((A,)).model_copy(update={"findings": devices})
        text = terminal.report_text(report)
        exported = "\n".join(f["remediation"] for f in in_json(report).values())
        for name in ("one", "two"):
            fix = f"{name}: follow https://example.org/{name}"
            assert fix in merged.remediation and fix in text and fix in exported


def test_a_group_of_one_problem_merges_with_a_group_of_several():
    def group(number, *names):
        problems = [Problem(Status.LOW, n, "seen", f"{n} why", "Turn them off.") for n in names]
        return grouped_finding("SSH", "ssh", f"{A}:{number}", problems, "Weak", ["nmap"])

    (merged,) = group_findings([group(22, "one"), group(2222, "one", "two"), group(23, "one")])
    assert merged.why_it_matters == "one: one why\ntwo: two why"
    assert merged.remediation == "Turn them off."


# Exposed ports


def test_a_port_is_raised_as_exposed_once():
    found = in_json(lab_report())
    for title, (_check, protocol, exposed) in SAME_AS_EXPOSED.items():
        for (name, target), item in found.items():
            if name != title:
                continue
            udp = "/udp" if protocol == "udp" else ""
            assert (exposed, target + udp) not in found
            assert REACHABLE in item["why_it_matters"] and FIREWALL_FIX in item["remediation"]
    # RDP has no such finding, and ajp-methods said nothing on 8009.
    assert {w for t, w in found if t == ADMIN} == {f"{A}:3389"}
    assert {w for t, w in found if t == JAVA} == {f"{A}:8009"}
    # A different problem keeps its EXPOSE finding.
    assert ("Database service exposed to the internet", f"{A}:6379") in found


def test_expose_still_lists_a_port_the_check_did_not_raise():
    skipped = lab_report(skip=("telnet", "r-services", "ipmi", "java-remoting"))
    found = in_json(skipped)
    assert {w for t, w in found if t == ADMIN} == {
        *(f"{A}:{n}" for n in (23, 513, 2323, 3389)),
        f"{A}:623/udp",
        f"{B}:23",
    }
    assert {w for t, w in found if t == JAVA} == {f"{A}:1099", f"{A}:8009"}


def test_a_tcp_port_is_not_hidden_by_the_udp_finding_on_the_same_number():
    from test_external import port, scan

    result = scan(port(623, "asf-rmcp"), port(623, "asf-rmcp", protocol="udp"))
    ipmi = next(f for f in lab_report((A,), mode="internal").findings if f.prefix == "IPMI")
    kept = join_exposures([ipmi, *exposure_findings(result)])
    assert [f.hosts for f in kept if f.prefix == "EXPOSE"] == [[f"{A}:623"]]


def test_internal_mode_keeps_its_levels_and_text():
    ipmi = in_json(lab_report((A,), mode="internal"))["IPMI exposed", f"{A}:623"]
    assert ipmi["status"] == "low" and ipmi["remediation"] is None
    assert REACHABLE not in ipmi["why_it_matters"]


# One finding for one cause


def test_smb_sessions_have_a_line_each():
    found = in_json(lab_report())
    listed = found["SMB shares listed without a password", f"{A}:445"]
    null, guest = listed["observed"].splitlines()
    assert null.startswith("null session: ") and "public (READ)" in null
    assert guest.startswith("guest session: accepted, share listing refused (")
    assert "on public for the null session" in listed["why_it_matters"]
    accepted = found["SMB null or guest session accepted", f"{B}:445"]
    assert [x.split(":")[0] for x in accepted["observed"].splitlines()] == [
        "null session",
        "guest session",
    ]


def test_rdp_is_a_line_of_the_ntlm_finding():
    found = in_json(lab_report((A,)))
    web, rdp = (found["NTLM discloses host and domain names", f"{A}:{n}"] for n in (80, 3389))
    assert rdp["observed"].startswith("RDP: Target_Name=ACME, ")
    assert web["observed"].startswith("HTTP: ")
    assert rdp["prefix"] == "NTLM" and rdp["check"] == web["check"]
    assert "rdp-ntlm-info" in rdp["reproduce"][0]


def test_poodle_is_on_the_sslv3_line_only():
    found = in_json(lab_report((A,)))
    legacy = found["Legacy SSL or TLS protocols offered", f"{A}:443"]["observed"]
    assert legacy == (
        "1. HIGH SSLv3 offered: SSLv3 accepted with CBC suites, open to POODLE (CVE-2014-3566)"
    )
    assert "SSLv3" not in found["Weak TLS cipher suites offered", f"{A}:443"]["observed"]


def test_a_device_is_named_by_one_finding():
    report = lab_report((A,))
    assert "Edge device identified" not in titles_on(report, f"{A}:4443")
    known = in_json(report)["Edge device version not known", f"{A}:4443"]
    assert known["observed"].startswith('Fortinet FortiGate: redirect "/remote/login"; version')
    # CISA KEV lists nothing for F5 in this feed, so there is nothing to check a version against.
    assert "Edge device identified" in titles_on(report, f"{A}:4444")


def test_end_of_life_products_keep_their_own_fix_reference_and_row(tmp_path):
    report = lab_report()
    found = in_json(report)
    redis = found["End-of-life software", f"{B}:6379"]
    nginx = found["End-of-life software", f"{B}:80"]
    assert redis["observed"].splitlines()[0] == "Redis 7.0.15: Redis 7.0 ended 2024-07-29"
    assert "https://example.org/redis" in redis["remediation"]
    assert "nginx" not in redis["remediation"] + redis["markdown"]
    assert redis["references"] == ["https://endoflife.date/redis"]
    assert nginx["references"] == ["https://endoflife.date/nginx"]
    assert redis["reproduce"] == [f"nmap -Pn -sV -p 6379 {B}"]
    (merged,) = [f for f in group_findings(report.findings) if f.prefix == "EOL"]
    assert len(merged.markdown.splitlines()) == 2 + 3  # one table, a row per port
    assert merged.remediation.splitlines() == [
        "Redis: upgrade to 8.12 or later: https://example.org/redis",
        "nginx: upgrade to 1.31 or later: https://example.org/nginx",
        "Or confirm the vendor or distro still supports this build.",
    ]
    assert export.to_html(report).count("| Host | Software |") == 1 + 3  # By finding, By host


def test_a_port_open_on_tcp_and_udp_keeps_its_protocol_and_command():
    from portgoblin.analysis.versions import VersionIntel

    eol = "Memcached 1.4 ended 2017-07-21 (https://endoflife.date/memcached)"
    cpe = "cpe:2.3:a:memcached:memcached:1.4.25"
    row = version_rows((A,))[0]
    rows = [
        row.model_copy(update={"target": f"{A}:11211{end}", "eol": eol, "eol_cpe": cpe})
        for end in ("", "/udp")
    ]
    report = lab_report((A,)).model_copy(
        update={"findings": VersionIntel(None)._findings(rows), "version_rows": rows}
    )
    found = in_json(report)
    tcp = found["End-of-life software", f"{A}:11211"]
    udp = found["End-of-life software", f"{A}:11211/udp"]
    assert (tcp["protocol"], tcp["reproduce"]) == ("tcp", [f"nmap -Pn -sV -p 11211 {A}"])
    assert (udp["protocol"], udp["reproduce"]) == ("udp", [f"nmap -Pn -sV -sU -p 11211 {A}"])


def test_a_command_that_names_no_host_is_on_every_host():
    ver = Finding(
        prefix="VER",
        check="version-intelligence",
        title="nginx 1.24.0: KEV-listed CVE",
        status=Status.HIGH,
        hosts=[f"{A}:443", f"{B}:80"],
        why_it_matters="Known exploited.",
        reproduce=[
            f"nmap -Pn -sV -p 443 {A}",
            f"nmap -Pn -sV -p 80 {B}",
            "searchsploit --cve CVE-2023-44487",
        ],
    )
    found = in_json(lab_report().model_copy(update={"findings": [ver]}))
    for port, host in ((443, A), (80, B)):
        assert found[ver.title, f"{host}:{port}"]["reproduce"] == [
            f"nmap -Pn -sV -p {port} {host}",
            "searchsploit --cve CVE-2023-44487",
        ]


def test_no_forward_secrecy_is_info():
    weak = in_json(lab_report((A,)))["Weak TLS cipher suites offered", f"{A}:9443"]
    assert weak["status"] == "info"
    assert weak["observed"].startswith("1. INFO No forward secrecy: ")


# --compare with a 0.1.4 file


def compared(now, earlier=OLD):
    old = comparing.load(earlier)
    return comparing.compare(
        old, comparing.Earlier.model_validate(export.document(now)), now, "old.json"
    )


def test_an_unchanged_host_has_nothing_new_and_nothing_fixed_since_0_1_4():
    out = compared(lab_report())
    assert comparing.counts(out.findings) == {"still present": len(in_json(lab_report()))}
    assert not out.ports
    assert {f.note for f in out.findings if f.note} == {"was LOW"}
    (warning,) = out.warnings
    assert "renamed or joined since then are matched" in warning


def test_the_check_that_names_an_exposed_port_can_change_between_runs(tmp_path):
    """Telnet exposed is the same thing as its EXPOSE finding, whichever run had the check."""
    path = tmp_path / "earlier.json"
    skipped = lab_report(skip=("telnet", "r-services", "ipmi", "java-remoting"))
    path.write_text(export.to_json(skipped), encoding="utf-8")
    for out in (compared(lab_report(), path), compared(skipped)):
        assert set(comparing.counts(out.findings)) == {"still present"}
    notes = {
        f.target: f.note
        for f in compared(lab_report(), path).findings
        if f.title == "Telnet exposed"
    }
    assert notes == dict.fromkeys((f"{A}:23", f"{A}:2323", f"{B}:23"), f"was {ADMIN}")


def test_a_device_kev_starts_listing_is_not_new_and_not_fixed():
    now = lab_report((A,))
    old = comparing.load(OLD)
    for target in old.targets:
        for module in target.modules:
            module.findings = [f for f in module.findings if f.check.split("/")[0] != "edge-kev"]
    document = comparing.Earlier.model_validate(export.document(now))
    out = comparing.compare(old, document, now, "old.json")
    (device,) = [f for f in out.findings if f.target == f"{A}:4443" and "Edge" in f.title]
    assert (device.change, device.note) == ("still present", "was Edge device identified")


def test_one_of_two_weak_ciphers_fixed_is_still_present():
    """In 0.1.4 this was one finding fixed and another new, as the title changed."""

    def ciphers(*names):
        problems = [Problem(Status.LOW, n, "seen", "why", "fix") for n in names]
        title = "Weak TLS cipher suites offered"
        return grouped_finding("TLS", "tls", f"{A}:443", problems, title, ["nmap"])

    report = lab_report((A,))
    before = report.model_copy(update={"findings": [ciphers("RC4", "3DES")]})
    now = report.model_copy(update={"findings": [ciphers("3DES")]})
    old = comparing.Earlier.model_validate(export.document(before))
    out = comparing.compare(
        old, comparing.Earlier.model_validate(export.document(now)), now, "old.json"
    )
    assert comparing.counts(out.findings) == {"still present": 1}


def test_every_title_the_checks_can_group_is_mapped():
    """Each problem name of a grouped finding was a title and a check key in 0.1.4."""
    from portgoblin.checks import ssh, tls

    names = [("SSH", c[3]) for c in ssh.CATEGORIES]
    names += [("TLS", title) for _level, title, _why in tls.PROTOCOLS.values()]
    names += [("TLS", title) for _pattern, _level, title, _why in tls.WARNINGS]
    names += [("TLS", f"Cipher suites graded {g} by nmap offered") for g in tls.WEAK_GRADES]
    for prefix, name in names:
        assert any(p == prefix and old.fullmatch(name) for p, old, _new in TITLES), name


def test_findings_that_already_have_the_new_titles_come_back_as_they_are():
    document = comparing.Earlier.model_validate(export.document(lab_report()))
    for target in document.targets:
        before = [f.model_dump() for f in target.findings]
        after = [f.model_dump() for f in renamed(target.findings)]
        assert sorted(map(str, after)) == sorted(map(str, before))
