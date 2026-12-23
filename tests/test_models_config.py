import tomllib

import pytest

from portgoblin.core.config import REPO_CONFIG, Config, ConfigError, load_config
from portgoblin.core.models import (
    ORDER,
    SEVERITIES,
    Finding,
    Status,
    assign_ids,
    cvss_level,
    group_findings,
    worst,
)


def finding(host, prefix="SMB", status=Status.MEDIUM, title="SMB signing not required"):
    return Finding(
        prefix=prefix,
        check="smb-signing",
        title=title,
        status=status,
        hosts=[host],
        why_it_matters="Allows NTLM relay attacks against these hosts.",
        reproduce=[f"nmap -p445 --script smb2-security-mode {host.split(':')[0]}"],
    )


def test_findings_grouped_across_hosts():
    items = [finding(f"10.0.0.{i}:445") for i in range(1, 41)]
    items.append(finding("10.0.0.99:3389", prefix="RDP", title="RDP without NLA"))
    items.append(finding("10.0.0.1:445"))
    grouped = group_findings(items)
    assert [(g.prefix, g.title) for g in grouped] == [
        ("SMB", "SMB signing not required"),
        ("RDP", "RDP without NLA"),
    ]
    assert len(grouped[0].hosts) == 40
    assert len(grouped[0].reproduce) == 40


def test_different_status_not_merged():
    grouped = group_findings([finding("a:1"), finding("b:1", status=Status.OK)])
    assert len(grouped) == 2


def test_same_title_at_different_levels_is_one_finding_at_the_worst():
    (grouped,) = group_findings([finding("a:1"), finding("b:1", status=Status.HIGH)])
    assert grouped.status is Status.HIGH and grouped.hosts == ["a:1", "b:1"]
    assert grouped.levels == {"a:1": Status.MEDIUM, "b:1": Status.HIGH}
    (same,) = group_findings([finding("a:1"), finding("b:1")])
    assert same.levels == {}  # nothing to tell apart


def test_grouping_does_not_mutate_input():
    first = finding("a:1")
    group_findings([first, finding("b:1")])
    assert first.hosts == ["a:1"]


def test_order_and_worst():
    assert ORDER == [
        Status.CRITICAL,
        Status.HIGH,
        Status.MEDIUM,
        Status.LOW,
        Status.INFO,
        Status.MANUAL_CHECK,
        Status.OBSERVATION,
        Status.NOT_ASSESSED,
        Status.OK,
    ]
    assert tuple(ORDER[:5]) == SEVERITIES
    assert worst([Status.LOW, Status.CRITICAL, Status.INFO]) is Status.CRITICAL
    assert worst([Status.OK, Status.MANUAL_CHECK]) is Status.MANUAL_CHECK
    assert not hasattr(Status, "ISSUE")


@pytest.mark.parametrize(
    ("score", "level"),
    [
        (9.8, Status.CRITICAL),
        (9.0, Status.CRITICAL),
        (8.9, Status.HIGH),
        (7.0, Status.HIGH),
        (6.9, Status.MEDIUM),
        (4.0, Status.MEDIUM),
        (3.9, Status.LOW),
        (0.0, Status.LOW),
    ],
)
def test_cvss_bands(score, level):
    assert cvss_level(score) is level


def test_ids_numbered_per_prefix_worst_first():
    items = [
        finding("a:445", status=Status.LOW, title="SMB guest session accepted"),
        finding("a:445", status=Status.OK, title="SMBv1 enabled"),
        finding("a:445", status=Status.HIGH, title="SMB null session share listing"),
        finding("a:3389", prefix="RDP", status=Status.INFO, title="RDP discloses names"),
        finding("a:445", status=Status.MEDIUM, title="SMB signing not required"),
    ]
    numbered = {(f.prefix, f.title): f.finding_id for f in assign_ids(items)}
    assert numbered == {
        ("SMB", "SMB null session share listing"): "SMB-001",
        ("SMB", "SMB signing not required"): "SMB-002",
        ("SMB", "SMB guest session accepted"): "SMB-003",
        ("SMB", "SMBv1 enabled"): "SMB-004",
        ("RDP", "RDP discloses names"): "RDP-001",
    }


def test_repo_config_matches_built_in_defaults():
    data = tomllib.loads(REPO_CONFIG.read_text())
    assert Config.model_validate(data) == Config()


def test_config_rejects_unknown_keys(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text("[rates]\ninternl = 5\n")
    with pytest.raises(ConfigError):
        load_config(path)


def test_config_override(tmp_path):
    path = tmp_path / "c.toml"
    path.write_text("[rates]\ninternal = 500\n[scan]\nudp_parallel = false\n")
    config, used = load_config(path)
    assert used == path
    assert config.rates.internal == 500 and config.rates.external == 100
    assert config.scan.udp_parallel is False


def test_missing_explicit_config(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "nope.toml")
