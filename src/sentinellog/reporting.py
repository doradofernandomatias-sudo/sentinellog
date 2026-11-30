import json
from collections import Counter
from dataclasses import asdict
from html import escape

from jinja2 import Environment, PackageLoader, select_autoescape

from sentinellog.models import Check, Event, Finding

_SEVERITIES = ("critical", "high", "medium", "low")


def _cell(text: str) -> str:
    text = " ".join(text.splitlines())
    return "".join(f"\\{char}" if char in "\\`*_{}[]|!" else escape(char) for char in text)


def render(
    format: str, events: list[Event], findings: list[Finding], checks: list[Check], ignored: int
) -> str:
    if format == "json":
        return json.dumps(
            {"events": [asdict(event) for event in events], "ignored_lines": ignored,
             "findings": [asdict(finding) for finding in findings],
             "checks": [asdict(check) for check in checks]},
            default=lambda stamp: stamp.isoformat(), indent=2,
        )
    if format == "md":
        lines = [
            "# SentinelLog report", "",
            f"{len(events)} events · {len(findings)} findings · {ignored} ignored lines", "",
            "## Findings", "",
            "| Severity | Finding | MITRE ATT&CK | Detail |", "| --- | --- | --- | --- |",
        ]
        for result in findings:
            technique = f"{result.technique.id} — {result.technique.name}"
            cells = (result.severity, result.title, technique, result.detail)
            lines.append("| " + " | ".join(map(_cell, cells)) + " |")
        if checks:
            lines.extend(["", "## Hardening checks", "", "| Check | Status | Severity | Detail |",
                          "| --- | --- | --- | --- |"])
            for check in checks:
                cells = (check.id, check.status, check.severity, check.detail)
                lines.append("| " + " | ".join(map(_cell, cells)) + " |")
        return "\n".join(lines)
    severity = Counter(finding.severity for finding in findings)
    by_hour = Counter(event.timestamp.strftime("%Y-%m-%d %H:00") for event in events)
    top_ip = Counter(event.src_ip for event in events if event.src_ip).most_common(8)
    env = Environment(loader=PackageLoader("sentinellog"), autoescape=select_autoescape())
    return env.get_template("report.html").render(
        findings=findings, checks=checks, severity=severity, severities=_SEVERITIES,
        event_count=len(events), ignored=ignored,
        charts={
            "severity": [(level.title(), severity[level]) for level in _SEVERITIES],
            "timeline": sorted(by_hour.items()),
            "addresses": top_ip,
        },
    )
