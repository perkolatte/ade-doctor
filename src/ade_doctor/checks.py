"""Cross-check Apple Business assignments against each MDM's view of the world.

Pure functions over snapshots, so every rule is testable without a network.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .abm import Device, Server, Snapshot
from .mdm import MdmHost, MdmView, normalize_server_id

# Families that enroll through Automated Device Enrollment. Apple Watch doesn't.
ADE_FAMILIES = {"Mac", "iPhone", "iPad", "iPod", "AppleTV", "Vision"}
ERROR, WARNING = "error", "warning"


@dataclass
class Finding:
    severity: str  # error: the device or token will fail zero-touch; warning: needs a look
    code: str
    subject: str  # serial number or token
    message: str

    def as_dict(self) -> dict:
        return {"severity": self.severity, "code": self.code, "subject": self.subject, "message": self.message}


@dataclass
class Report:
    findings: list[Finding]
    devices_checked: int = 0
    by_service: Counter = field(default_factory=Counter)  # service name -> devices assigned
    unassigned: int = 0
    unchecked_services: set[str] = field(default_factory=set)  # assigned services no adapter covers

    def worst(self) -> str | None:
        severities = {f.severity for f in self.findings}
        return ERROR if ERROR in severities else WARNING if WARNING in severities else None


def _device_label(d: Device) -> str:
    bits = [d.model or d.family]
    if d.order_number:
        bits.append(f"order {d.order_number}")
    if d.added:
        bits.append(f"added {d.added[:10]}")
    return ", ".join(bits)


def check_tokens(
    view: MdmView, services: dict[str, Server], now: datetime, warn_days: int, mapped_by_hand: bool = False
) -> list[Finding]:
    """services: normalized Apple Business service ID -> service."""
    out = []
    for t in view.tokens:
        subject = f"{view.name} token"
        for p in t.problems:
            out.append(Finding(ERROR, "token_problem", subject, f"{t.name}: {p}"))
        if t.renew_date is not None:
            left = t.renew_date - now
            if left <= timedelta(0):
                out.append(
                    Finding(
                        ERROR,
                        "token_expired",
                        subject,
                        f"{t.name} expired {t.renew_date:%Y-%m-%d}: new devices won't sync until it's renewed",
                    )
                )
            elif left <= timedelta(days=warn_days):
                out.append(
                    Finding(
                        WARNING,
                        "token_expiring",
                        subject,
                        f"{t.name} expires {t.renew_date:%Y-%m-%d} (in {left.days} days)",
                    )
                )
        # With --fleet-service the operator has told us which service is the MDM's, so a token
        # that matches nothing is most likely another org's; don't keep failing the run over it.
        # Fleet's ID comes from Apple's device enrollment API (server_uuid). Apple doesn't document
        # that it equals the Apple Business API's service ID, so a mismatch lists the choices.
        if t.server_id and t.server_id not in services and not mapped_by_hand:
            choices = "; ".join(f"{s.name} = {s.id}" for s in sorted(services.values(), key=lambda s: s.name))
            out.append(
                Finding(
                    WARNING,
                    "token_unmatched",
                    subject,
                    f"{t.name}: no device management service in Apple Business has this token's server ID; "
                    f"it may belong to another Apple Business org. If one of these services is "
                    f"{view.name}'s, pass {view.flag} ID: {choices or 'none found'}",
                )
            )
    return out


def diagnose(
    snap: Snapshot,
    views: list[MdmView],
    now: datetime,
    warn_days: int = 30,
    extra_service_ids: dict[str, set[str]] | None = None,
) -> Report:
    """extra_service_ids: view name -> Apple Business service IDs to treat as that MDM's,
    for when its token doesn't report a server ID that matches."""
    services = {normalize_server_id(s.id): s for s in snap.servers}
    owner: dict[str, MdmView] = {}
    findings: list[Finding] = []
    single_org: dict[str, bool] = {}  # view name -> all its tokens are this org's
    for view in views:
        extra = {normalize_server_id(x) for x in (extra_service_ids or {}).get(view.name, ())}
        findings += check_tokens(view, services, now, warn_days, mapped_by_hand=bool(extra))
        single_org[view.name] = all(t.server_id in services for t in view.tokens) if view.tokens else False
        for sid in view.server_ids | extra:
            owner[sid] = view

    assigned = snap.server_for()
    conflicts = snap.conflicts()
    report = Report(findings)
    by_serial: dict[str, Device] = {}
    for d in snap.devices:
        if d.released or d.family not in ADE_FAMILIES:
            continue
        by_serial[d.serial.upper()] = d
        report.devices_checked += 1
        server = assigned.get(d.id)
        if d.id in conflicts:
            names = " and ".join(sorted(x.name for x in conflicts[d.id]))
            findings.append(
                Finding(
                    WARNING,
                    "assignment_unknown",
                    d.serial,
                    f"listed by both {names}, probably reassigned mid-run; run again to confirm",
                )
            )
            continue
        if server is None:
            if d.status == "ASSIGNED":
                # Apple says it's assigned but no service lists it: it probably changed while we read.
                findings.append(
                    Finding(
                        WARNING,
                        "assignment_unknown",
                        d.serial,
                        f"Apple Business marks it assigned, but no device management service lists it; "
                        f"run again to confirm ({_device_label(d)})",
                    )
                )
            else:
                report.unassigned += 1
                findings.append(
                    Finding(
                        ERROR,
                        "unassigned",
                        d.serial,
                        f"not assigned to any device management service, so it will skip automated enrollment "
                        f"({_device_label(d)})",
                    )
                )
            continue
        report.by_service[server.name] += 1
        view = owner.get(normalize_server_id(server.id))
        if view is None:
            report.unchecked_services.add(server.name)
            continue
        findings += _check_assigned(d, server.name, view)

    for view in views:
        for serial, host in view.hosts.items():
            if host.enrollment != "pending":
                continue
            d = by_serial.get(serial)
            server = assigned.get(d.id) if d else None
            if d is None:
                # A Fleet connected to several Apple Business orgs has other orgs' devices pending
                # too; only call it stale when every token belongs to the org being checked.
                if single_org[view.name]:
                    findings.append(
                        Finding(
                            WARNING,
                            "stale_pending",
                            serial,
                            f"{view.name} still lists it as pending automated enrollment, "
                            "but it's no longer in Apple Business",
                        )
                    )
                continue
            if server is None:
                continue  # already reported as unassigned
            other = owner.get(normalize_server_id(server.id))
            if other is view:
                continue
            if other is not None:
                detail = f"it will enroll in {other.name}, not {view.name}"
            else:
                detail = (
                    f"if that isn't {view.name}'s service, it will enroll there; if it is, pass {view.flag} to map it"
                )
            findings.append(
                Finding(
                    WARNING,
                    "stale_pending",
                    serial,
                    f"{view.name} lists it as pending, but Apple Business assigns it to {server.name}: {detail}",
                )
            )
    findings.sort(key=lambda f: (f.severity != ERROR, f.code, f.subject))
    return report


def _check_assigned(d: Device, service: str, view: MdmView) -> list[Finding]:
    if d.family not in view.families:
        return [
            Finding(
                ERROR,
                "unsupported_family",
                d.serial,
                f"assigned to {service}, but {view.name} can't manage {d.family} devices ({_device_label(d)})",
            )
        ]
    host = view.find(d.serial)
    if host is None:
        return [
            Finding(
                ERROR,
                "missing_in_mdm",
                d.serial,
                f"assigned to {service} in Apple Business, but {view.name} has no record of it: "
                f"check that {view.name}'s token is syncing ({_device_label(d)})",
            )
        ]
    if host.profile_error:
        return [
            Finding(
                ERROR,
                "profile_error",
                d.serial,
                f"{view.name} couldn't assign its enrollment profile, so Setup Assistant won't enroll it",
            )
        ]
    if host.profile_missing:
        if host.enrollment in ("pending", None):
            return [
                Finding(
                    ERROR,
                    "no_enrollment_profile",
                    d.serial,
                    f"{view.name} has it from Apple Business, but no {view.profile_term} covers it, "
                    f"so Setup Assistant won't enroll it ({_device_label(d)})",
                )
            ]
        # Enrolled already, so nothing breaks today; it would after an erase.
        out = [
            Finding(
                WARNING,
                "no_enrollment_profile",
                d.serial,
                f"enrolled in {view.name}, but no {view.profile_term} covers it any more: "
                "after an erase it won't re-enroll automatically",
            )
        ]
        return out + _check_enrollment(d, service, view, host)
    return _check_enrollment(d, service, view, host)


def _check_enrollment(d: Device, service: str, view: MdmView, host: MdmHost) -> list[Finding]:
    if host.enrollment == "manual":
        return [
            Finding(
                WARNING,
                "manual_enrollment",
                d.serial,
                f"enrolled in {view.name} manually, not through automated enrollment: the user can remove management",
            )
        ]
    if host.enrollment == "personal":
        return [
            Finding(
                WARNING,
                "personal_enrollment",
                d.serial,
                f"enrolled in {view.name} as a personal device (user enrollment), not through automated enrollment, "
                "though it's company-owned in Apple Business",
            )
        ]
    if host.enrollment == "off":
        return [Finding(WARNING, "unenrolled", d.serial, f"assigned to {service} but not enrolled in {view.name}")]
    return []
