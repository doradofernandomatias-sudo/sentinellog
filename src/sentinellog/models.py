from dataclasses import dataclass
from datetime import datetime
from typing import Literal

Severity = Literal["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    host: str
    process: str
    pid: int | None
    event_type: str
    user: str | None
    src_ip: str | None
    raw: str


@dataclass(frozen=True)
class Technique:
    id: str
    name: str


@dataclass(frozen=True)
class Finding:
    rule: str
    title: str
    severity: Severity
    technique: Technique
    detail: str
    timestamp: datetime | None = None
    src_ip: str | None = None
    attempts: int | None = None
    window_seconds: int | None = None


@dataclass(frozen=True)
class Check:
    id: str
    status: Literal["pass", "fail", "skip"]
    severity: Severity
    detail: str
    technique: Technique
