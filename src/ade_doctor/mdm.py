"""What ade-doctor needs from an MDM, independent of which MDM it is.

Each adapter (Fleet, Jamf Pro, Iru) turns its API into an MdmView.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

# Direct lookups allowed per run before trusting the host list as-is. A few devices missing
# is a listing race; hundreds missing means the token isn't syncing, and lookups won't help.
MAX_LOOKUPS = 50


def normalize_server_id(value: str) -> str:
    """Apple shows a service ID as 32 hex digits; MDMs often show the same UUID with dashes."""
    return value.replace("-", "").upper()


@dataclass
class MdmHost:
    serial: str
    enrollment: str | None  # automatic, manual, personal, pending, off, or None if unknown
    profile_error: bool = False  # the MDM couldn't assign its enrollment profile to the device
    group: str = ""  # the MDM's grouping for the host (Fleet: fleet/team name)
    # The MDM has the device from Apple Business but no enrollment profile covers it
    # (Jamf: no PreStage; Iru: no Blueprint or Blueprint Routing), so Setup Assistant won't enroll it.
    profile_missing: bool = False


@dataclass
class MdmToken:
    """The MDM's Apple Business server token (Automated Device Enrollment token)."""

    name: str
    server_id: str | None  # normalized; matches an Apple Business device management service ID
    renew_date: datetime | None
    problems: list[str] = field(default_factory=list)  # e.g. "Apple's terms changed and must be accepted"


@dataclass
class MdmView:
    name: str  # e.g. "Fleet"
    families: set[str]  # Apple productFamily values this MDM can manage
    tokens: list[MdmToken]
    hosts: dict[str, MdmHost]  # upper-cased serial -> host
    # Fetches one host by serial (None if the MDM has none), for confirming a host missing from
    # `hosts`: a host deleted while the list was paged shifts the rest, so one can fall between pages.
    lookup: Callable[[str], MdmHost | None] | None = None
    lookups_left: int = MAX_LOOKUPS
    key: str = ""  # CLI stem: --<key>-service; defaults to the lower-cased name
    profile_term: str = "enrollment profile"  # what the MDM calls the thing that enrolls a device

    @property
    def flag(self) -> str:
        return f"--{self.key or self.name.lower()}-service"

    @property
    def server_ids(self) -> set[str]:
        return {t.server_id for t in self.tokens if t.server_id}

    def find(self, serial: str) -> MdmHost | None:
        serial = serial.upper()
        host = self.hosts.get(serial)
        if host is None and self.lookup is not None and self.lookups_left > 0:
            self.lookups_left -= 1
            host = self.lookup(serial)
            if host is not None:
                self.hosts[serial] = host
        return host
