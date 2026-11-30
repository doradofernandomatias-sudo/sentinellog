from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path

import yaml

from sentinellog.models import Event, Finding, Technique


@dataclass(frozen=True)
class Rule:
    enabled: bool
    threshold: int | None = None
    window_seconds: int | None = None


def load_rules(path: Path | None = None) -> dict[str, Rule]:
    defaults = yaml.safe_load(files("sentinellog").joinpath("rules.yaml").read_text())
    overrides = {} if path is None else yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(overrides, dict):
        raise ValueError("Rules must be a YAML mapping")
    for name, values in overrides.items():
        if name not in defaults or not isinstance(values, dict) or values.keys() - defaults[name]:
            raise ValueError(f"Unknown rule or settings: {name}")
        defaults[name].update(values)
    for name, values in defaults.items():
        if not isinstance(values["enabled"], bool):
            raise ValueError(f"{name}.enabled must be true or false")
        for field in values.keys() - {"enabled"}:
            if type(values[field]) is not int or values[field] < 1:
                raise ValueError(f"{name}.{field} must be a positive integer")
    return {name: Rule(**values) for name, values in defaults.items()}


def _prune(queue: deque[datetime], now: datetime, seconds: int) -> None:
    cutoff = now - timedelta(seconds=seconds)
    while queue and queue[0] < cutoff:
        queue.popleft()


def detect(events: Iterable[Event], rules: dict[str, Rule]) -> list[Finding]:
    findings = []
    brute = rules["ssh_brute_force"]
    success = rules["ssh_success_after_failures"]
    brute_attempts: dict[str, deque[datetime]] = {}
    account_attempts: dict[tuple[str, str, str | None], deque[datetime]] = {}
    assert brute.threshold and brute.window_seconds and success.threshold and success.window_seconds
    for event in sorted(events, key=lambda event: event.timestamp):
        ip, now = event.src_ip, event.timestamp
        if ip and event.event_type in {"ssh_failure", "ssh_success"}:
            if brute.enabled and event.event_type == "ssh_failure":
                queue = brute_attempts.setdefault(ip, deque())
                _prune(queue, now, brute.window_seconds)
                queue.append(now)
                if len(queue) == brute.threshold:
                    findings.append(Finding(
                        "ssh_brute_force", "SSH brute force", "high",
                        Technique("T1110.001", "Password Guessing"),
                        f"{ip}: {len(queue)} failures in {brute.window_seconds}s",
                        now, ip, len(queue), brute.window_seconds,
                    ))
            if success.enabled:
                key = (event.host, ip, event.user)
                if event.event_type == "ssh_failure":
                    queue = account_attempts.setdefault(key, deque())
                    _prune(queue, now, success.window_seconds)
                    queue.append(now)
                else:
                    queue = account_attempts.pop(key, deque())
                    _prune(queue, now, success.window_seconds)
                    if len(queue) >= success.threshold:
                        findings.append(Finding(
                            "ssh_success_after_failures", "SSH login after failures", "critical",
                            Technique("T1078", "Valid Accounts"),
                            f"{event.user} on {event.host} from {ip} after {len(queue)} failures",
                            now, ip, len(queue), success.window_seconds,
                        ))
        elif event.event_type == "sudo" and rules["sudo"].enabled:
            findings.append(Finding(
                "sudo", "Sudo command observed", "low",
                Technique("T1548.003", "Sudo and Sudo Caching"),
                f"{event.user} used sudo on {event.host}", now,
            ))
        elif event.event_type == "user_created" and rules["user_created"].enabled:
            findings.append(Finding(
                "user_created", "Local user created", "medium",
                Technique("T1136.001", "Local Account"),
                f"{event.user} created on {event.host}", now,
            ))
    return findings
