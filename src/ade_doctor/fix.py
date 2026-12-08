"""--fix: assign unassigned devices to a device management service by rule.

Rules are a JSON file, read top to bottom; the first rule that matches a device wins:

    {"rules": [
      {"service": "Jamf Pro", "families": ["Mac"]},
      {"service": "Fleet", "order_numbers": ["ORD-1002"], "models": ["iPad"]},
      {"service": "1F97349736CF4614A94F624E705841AD", "serials": ["C02XXXXXXXXX"]}
    ]}

A rule matches when every condition it gives matches (any value in a list will do):
families (Apple's productFamily, exact), order_numbers (exact), models (substring of the
model name, any case) and serials (exact, any case). A rule with no conditions is refused,
so a typo can't send every device to one service. `service` is a service name or ID.

Only devices that are unassigned in Apple Business are touched: --fix never moves a device
from one service to another. Without --apply it only prints the plan.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .abm import AbmClient, Activity, Device, Server, Snapshot
from .checks import ADE_FAMILIES
from .mdm import normalize_server_id

CONDITIONS = ("families", "order_numbers", "models", "serials")
BATCH = 100  # devices per assign request; Apple doesn't document a limit, so stay modest


class RuleError(ValueError):
    """The rules file is unusable."""


@dataclass
class Rule:
    service: Server
    families: set[str]
    order_numbers: set[str]
    models: list[str]
    serials: set[str]

    def matches(self, d: Device) -> bool:
        return (
            (not self.families or d.family in self.families)
            and (not self.order_numbers or d.order_number in self.order_numbers)
            and (not self.models or any(m in d.model.lower() for m in self.models))
            and (not self.serials or d.serial.upper() in self.serials)
        )


def load_rules(path: Path, servers: list[Server]) -> list[Rule]:
    try:
        raw = json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise RuleError(f"can't read rules file {path}: {e}") from e
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list) or not raw["rules"]:
        raise RuleError('the rules file needs a non-empty "rules" list')
    by_id = {normalize_server_id(s.id): s for s in servers}
    by_name: dict[str, list[Server]] = {}
    for s in servers:
        by_name.setdefault(s.name, []).append(s)
    rules = []
    for n, r in enumerate(raw["rules"], 1):
        if not isinstance(r, dict):
            raise RuleError(f"rule {n} isn't an object")
        unknown = set(r) - {"service", *CONDITIONS}
        if unknown:
            raise RuleError(f"rule {n} has unknown keys: {', '.join(sorted(unknown))}")
        name = r.get("service")
        if not isinstance(name, str) or not name:
            raise RuleError(f'rule {n} needs a "service" (a service name or ID)')
        service = by_id.get(normalize_server_id(name))
        if service is None:
            named = by_name.get(name, [])
            if len(named) > 1:
                raise RuleError(f'rule {n}: more than one service is named "{name}"; use its ID')
            if not named:
                choices = "; ".join(f"{s.name} = {s.id}" for s in servers) or "none found"
                raise RuleError(f'rule {n}: no service is named or has the ID "{name}" ({choices})')
            service = named[0]
        values = {}
        for key in CONDITIONS:
            v = r.get(key, [])
            if isinstance(v, str):
                v = [v]
            if not isinstance(v, list) or not all(isinstance(x, str) and x for x in v):
                raise RuleError(f"rule {n}: {key} must be a list of strings")
            if key in r and not v:
                # An empty list would match everything, not nothing.
                raise RuleError(f"rule {n}: {key} is empty; remove it or give at least one value")
            values[key] = v
        if not any(values.values()):
            raise RuleError(f"rule {n} has no conditions, so it would match every device; add at least one")
        rules.append(
            Rule(
                service,
                set(values["families"]),
                set(values["order_numbers"]),
                [m.lower() for m in values["models"]],
                {s.upper() for s in values["serials"]},
            )
        )
    return rules


@dataclass
class Plan:
    assignments: dict[str, list[Device]]  # service ID -> devices
    services: dict[str, Server]
    unmatched: list[Device]


def plan(snap: Snapshot, rules: list[Rule]) -> Plan:
    assigned = set(snap.server_for()) | set(snap.conflicts())
    out = Plan({}, {}, [])
    for d in snap.devices:
        if d.released or d.family not in ADE_FAMILIES or d.id in assigned or d.status == "ASSIGNED":
            continue
        rule = next((r for r in rules if r.matches(d)), None)
        if rule is None:
            out.unmatched.append(d)
            continue
        out.assignments.setdefault(rule.service.id, []).append(d)
        out.services[rule.service.id] = rule.service
    return out


def describe(p: Plan) -> str:
    lines = []
    for sid, devices in p.assignments.items():
        lines.append(f"Assign {len(devices)} device{'s' * (len(devices) != 1)} to {p.services[sid].name}:")
        for d in devices:
            extra = ", ".join(x for x in (d.model or d.family, d.order_number and f"order {d.order_number}") if x)
            lines.append(f"  {d.serial}  {extra}")
    if p.unmatched:
        lines.append(f"No rule matches {len(p.unmatched)} unassigned device{'s' * (len(p.unmatched) != 1)}:")
        lines += [f"  {d.serial}  {d.model or d.family}" for d in p.unmatched]
    if not p.assignments and not p.unmatched:
        lines.append("No unassigned devices: nothing to do.")
    return "\n".join(lines)


def apply(
    abm: AbmClient,
    p: Plan,
    wait: float = 120.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    on_started: Callable[[Server, Activity, int], None] | None = None,
) -> list[tuple[Server, Activity]]:
    """Send the assignments and wait (up to `wait` seconds overall) for Apple to finish them.

    on_started is called as soon as Apple accepts each request, so its activity ID is
    reported even if a later request or a status check fails.
    """
    started: list[tuple[Server, Activity]] = []
    for sid, devices in p.assignments.items():
        for i in range(0, len(devices), BATCH):
            batch = devices[i : i + BATCH]
            act = abm.assign(sid, [d.id for d in batch])
            started.append((p.services[sid], act))
            if on_started:
                on_started(p.services[sid], act, len(batch))
    deadline = clock() + wait
    results = []
    for server, act in started:
        delay = 2.0
        while not act.finished and clock() < deadline:
            sleep(delay)
            delay = min(delay * 2, 15.0)
            act = abm.activity(act.id)
        results.append((server, act))
    return results
