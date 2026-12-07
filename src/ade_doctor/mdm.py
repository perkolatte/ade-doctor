"""What ade-doctor needs from an MDM, independent of which MDM it is.

Each adapter (Fleet now; Jamf Pro and Iru later) turns its API into an MdmView.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


def normalize_server_id(value: str) -> str:
    """Apple shows a service ID as 32 hex digits; MDMs often show the same UUID with dashes."""
    return value.replace("-", "").upper()


@dataclass
class MdmHost:
    serial: str
    enrollment: str | None  # automatic, manual, personal, pending, off, or None if unknown
    profile_error: bool = False  # the MDM couldn't assign its enrollment profile to the device
    group: str = ""  # the MDM's grouping for the host (Fleet: fleet/team name)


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

    @property
    def server_ids(self) -> set[str]:
        return {t.server_id for t in self.tokens if t.server_id}
