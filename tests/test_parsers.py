from datetime import UTC, datetime
from pathlib import Path

import pytest

from sentinellog.parsers import parse_line, parse_lines

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_authlog_uses_reference_year_and_normalizes_ipv6():
    line = "Dec 31 23:59:59 demo sshd[42]: Failed publickey for invalid user test from 2001:0db8::1"
    event = parse_line(line, "authlog", reference=datetime(2026, 1, 1, tzinfo=UTC))
    assert event.timestamp == datetime(2025, 12, 31, 23, 59, 59, tzinfo=UTC)
    assert (event.host, event.process, event.pid) == ("demo", "sshd", 42)
    assert (event.event_type, event.user, event.src_ip) == ("ssh_failure", "test", "2001:db8::1")
    assert event.raw == line


@pytest.mark.parametrize(("reference", "year"), [
    (datetime(2024, 3, 1, tzinfo=UTC), 2024),
    (datetime(2025, 3, 1, tzinfo=UTC), 2024),
    (datetime(2024, 2, 28, tzinfo=UTC), 2020),
    (datetime(2101, 3, 1, tzinfo=UTC), 2096),
])
def test_authlog_finds_most_recent_leap_day(reference, year):
    event = parse_line("Feb 29 12:00:00 demo sshd: sample", "authlog", reference=reference)
    assert event.timestamp == datetime(year, 2, 29, 12, tzinfo=UTC)


@pytest.mark.parametrize("name,format", [
    ("journal.jsonl", "json"),
    ("journal-short-iso.log", "short-iso"),
])
def test_journal_examples_agree(name, format):
    with (SAMPLES / name).open() as lines:
        events, ignored = parse_lines(lines, format)
    assert ignored == 0
    assert [event.event_type for event in events] == ["ssh_failure", "ssh_success", "sudo"]
    assert events[0].timestamp == datetime(2026, 1, 12, 9, tzinfo=UTC)
    assert events[0].pid == 1200


def test_auto_and_account_events():
    lines = [
        "garbage",
        "",
        "Jan 12 09:00:00 box useradd[100]: new user: name=dev, UID=1000",
        "2026-01-12T10:02:00+0100 box adduser: Adding user `test' ...",
        '{"__REALTIME_TIMESTAMP":0,"_COMM":"sshd","MESSAGE":"Connection closed"}',
    ]
    events, ignored = parse_lines(lines)
    assert [event.event_type for event in events] == ["user_created", "user_created", "other"]
    assert [event.user for event in events] == ["dev", "test", None]
    assert events[1].timestamp == datetime(2026, 1, 12, 9, 2, tzinfo=UTC)
    assert events[2].host == "-"
    assert events[2].timestamp == datetime(1970, 1, 1, tzinfo=UTC)
    assert ignored == 1


@pytest.mark.parametrize(("line", "format"), [
    ("[]", "json"),
    ("{}", "auto"),
    ("{malformed", "auto"),
    ('{"__REALTIME_TIMESTAMP":0,"MESSAGE":[65,66]}', "json"),
    ("2026-01-12T04:10:00 box sshd: other", "short-iso"),
    ("Feb 30 09:00:00 box sshd: other", "authlog"),
])
def test_invalid_input_is_ignored(line, format):
    assert parse_line(line, format) is None


def test_bad_ssh_address_is_not_a_finding_event():
    event = parse_line("2026-01-12T09:00:00Z box sshd: Failed password for test from not-an-ip")
    assert event.event_type == "other"
