import ipaddress
import json
import re
from calendar import isleap
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sentinellog.models import Event

_PROCESS = r"(?P<process>[\w./@-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)"
_AUTHLOG = re.compile(r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d)"
                      r"\s+(?P<host>\S+)\s+" + _PROCESS + "$")
_ISO = re.compile(r"^(?P<stamp>\d{4}-\d\d-\d\dT\S+)\s+(?P<host>\S+)\s+" + _PROCESS + "$")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
_SSH = re.compile(
    r"^(?P<result>Failed|Accepted) \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)


def _classify(process: str, message: str) -> tuple[str, str | None, str | None]:
    if process.rsplit("/", 1)[-1] in {"sshd", "sshd-session"}:
        match = _SSH.match(message)
        if match:
            try:
                address = str(ipaddress.ip_address(match["ip"]))
            except ValueError:
                return "other", None, None
            return ("ssh_failure" if match["result"] == "Failed" else "ssh_success",
                    match["user"], address)
    if process == "sudo":
        match = re.match(r"\s*(\S+)\s*:\s*.*\bCOMMAND=", message)
        if match:
            return "sudo", match[1], None
    if process in {"useradd", "adduser"}:
        match = re.match(r"new user: name=([^,\s]+)|Adding user [`'\"]?([\w.-]+)", message)
        if match:
            return "user_created", match[1] or match[2], None
    return "other", None, None


def parse_line(
    line: str, format: str = "auto", *, reference: datetime | None = None
) -> Event | None:
    raw = line.rstrip("\r\n")
    if not raw.strip():
        return None
    if format == "auto":
        format = ("json" if raw.lstrip().startswith("{") else
                  "short-iso" if raw[0].isdigit() else "authlog")
    try:
        if format == "json":
            row = json.loads(raw)
            if not isinstance(row, dict):
                return None
            stamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(
                microseconds=int(row["__REALTIME_TIMESTAMP"])
            )
            host = row.get("_HOSTNAME", "-")
            process = row.get("SYSLOG_IDENTIFIER") or row.get("_COMM", "-")
            message = row["MESSAGE"]
            pid = row.get("SYSLOG_PID") or row.get("_PID")
            if not all(isinstance(value, str) for value in (host, process, message)):
                return None
        elif format in {"authlog", "short-iso"}:
            match = (_AUTHLOG if format == "authlog" else _ISO).match(raw)
            if not match:
                return None
            host, process, message, pid = (match[k] for k in ("host", "process", "message", "pid"))
            if format == "short-iso":
                stamp = datetime.fromisoformat(match["stamp"])
                if stamp.tzinfo is None:
                    return None
            else:
                anchor = reference or datetime.now().astimezone()
                month, day, clock = match["stamp"].split()
                month_number = _MONTHS.index(month) + 1
                year = anchor.year - ((month_number, int(day)) > (anchor.month, anchor.day))
                if (month_number, int(day)) == (2, 29):
                    while year > 0 and not isleap(year):
                        year -= 1
                hour, minute, second = map(int, clock.split(":"))
                stamp = datetime(year, month_number, int(day), hour, minute, second,
                                 tzinfo=reference.tzinfo if reference else None)
        else:
            raise ValueError(f"Unknown log format: {format}")
        pid = int(pid) if pid is not None else None
    except (KeyError, ValueError, TypeError, OverflowError):
        return None
    event_type, user, address = _classify(process, message)
    return Event(stamp.astimezone(UTC), host, process, pid, event_type, user, address, raw)


def parse_lines(lines: Iterable[str], format: str = "auto") -> tuple[list[Event], int]:
    events = []
    ignored = 0
    for line in lines:
        event = parse_line(line, format)
        if event is not None:
            events.append(event)
        elif line.strip():
            ignored += 1
    return events, ignored
