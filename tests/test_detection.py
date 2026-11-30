from datetime import UTC, datetime, timedelta

import pytest

from sentinellog.detection import detect, load_rules
from sentinellog.models import Event

ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)


def event(second, kind="ssh_failure", user="alice", address="192.0.2.1", host="test"):
    return Event(ORIGIN + timedelta(seconds=second), host, "sshd", 42, kind, user, address, "")


def test_sliding_window_sorts_and_includes_boundary_without_counting_old_attempts():
    events = [event(second) for second in (5, 6, 80, 150, 210, 306, 306, 307)]
    events += [event(second, address="192.0.2.2") for second in range(4)]
    findings = detect(reversed(events), load_rules())
    assert [(item.src_ip, item.timestamp, item.attempts, item.window_seconds) for item in findings] == [
        ("192.0.2.1", ORIGIN + timedelta(seconds=210), 5, 300),
        ("192.0.2.1", ORIGIN + timedelta(seconds=306), 5, 300),
    ]


def test_success_follows_same_host_ip_user_and_consumes_history():
    events = [
        event(0), event(1), event(2),
        event(3, "ssh_success", user="bob"), event(4, "ssh_success", host="other"),
        event(5, "ssh_success"), event(6, "ssh_success"),
    ]
    assert [(item.rule, item.attempts) for item in detect(events, load_rules())] == [
        ("ssh_success_after_failures", 3),
    ]


def test_rules_override_part_of_defaults(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("ssh_brute_force:\n  threshold: 2\nsudo:\n  enabled: false\n")
    findings = detect([event(0), event(1), event(2, "sudo")], load_rules(path))
    assert [item.rule for item in findings] == ["ssh_brute_force"]


@pytest.mark.parametrize("content", [
    "[]", "made_up: {}", "sudo: {threshold: 2}",
    "ssh_brute_force: {window_seconds: 0}", "sudo: {enabled: 0}",
])
def test_invalid_rules(content, tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_rules(path)
