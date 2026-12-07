from __future__ import annotations

import json

from .checks import ERROR, WARNING, Report


def as_json(report: Report) -> str:
    return json.dumps(
        {
            "devices_checked": report.devices_checked,
            "by_service": dict(sorted(report.by_service.items())),
            "unassigned": report.unassigned,
            "unchecked_services": sorted(report.unchecked_services),
            "findings": [f.as_dict() for f in report.findings],
        },
        indent=2,
    )


def as_text(report: Report) -> str:
    lines = []
    buckets = sorted(report.by_service.items()) + ([("unassigned", report.unassigned)] if report.unassigned else [])
    counts = ", ".join(f"{name}: {n}" for name, n in buckets)
    lines.append(f"Checked {report.devices_checked} devices in Apple Business" + (f" ({counts})." if counts else "."))
    if report.unchecked_services:
        names = ", ".join(sorted(report.unchecked_services))
        lines.append(f"Not cross-checked (no connected MDM covers it): {names}.")
    if not report.findings:
        lines.append("No problems found.")
        return "\n".join(lines)
    lines.append("")
    code_w = max(len(f.code) for f in report.findings)
    subj_w = max(len(f.subject) for f in report.findings)
    for f in report.findings:
        lines.append(f"{f.severity.upper():<8} {f.code:<{code_w}}  {f.subject:<{subj_w}}  {f.message}")
    errors = sum(f.severity == ERROR for f in report.findings)
    warnings = sum(f.severity == WARNING for f in report.findings)
    lines.append("")
    lines.append(f"{errors} error{'s' * (errors != 1)}, {warnings} warning{'s' * (warnings != 1)}.")
    return "\n".join(lines)
