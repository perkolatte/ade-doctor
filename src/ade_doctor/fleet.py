"""Fleet adapter: Apple Business tokens and Apple hosts from the Fleet REST API.

Needs Fleet Premium (Apple Business integration) and an API-only user with the
global admin role: observers can't list AB tokens and GitOps users can't list hosts.
"""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime, timezone

from .http import ApiError, Transport, Unauthorized, error_message, request, urllib_transport
from .mdm import MdmHost, MdmToken, MdmView, normalize_server_id

PER_PAGE = 500
APPLE_PLATFORMS = {"darwin", "ios", "ipados"}
ENROLLMENT = {
    "On (automatic)": "automatic",
    "On (manual)": "manual",
    "On (personal)": "personal",
    "On (manual - personal)": "personal",
    "Pending": "pending",
    "Off": "off",
}


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as e:
        raise ApiError(f"Fleet returned a renew_date that isn't a date: {value!r}") from e
    # Fleet sends UTC; a value without an offset is read as UTC rather than local time.
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


_NOT_FOUND = object()  # a 404, as opposed to a 200 whose body is null


class FleetClient:
    def __init__(self, url: str, token: str, transport: Transport = urllib_transport, sleep=time.sleep):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ApiError(f"FLEET_URL must start with https:// so the API token isn't sent in the clear: {url}")
        self.url = url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        self.transport, self.sleep = transport, sleep

    def _collection(self, path: str, keys: tuple[str, ...], missing_ok: bool = False) -> list[dict] | None:
        """The list under the first of `keys` in the response; an error if the shape is wrong,
        so a broken response can't pass for an empty inventory."""
        data = self._get(path, missing_ok)
        if data is _NOT_FOUND:
            return None
        if isinstance(data, dict) and data.get("error"):
            # Fleet can stream part of a list, then report an error in the same 200 response.
            raise ApiError(f"Fleet GET {path} failed partway: {data['error']}")
        if isinstance(data, dict):
            for k in keys:
                if isinstance(data.get(k), list) and all(isinstance(x, dict) for x in data[k]):
                    return data[k]
        raise ApiError(f"Fleet GET {path} returned an unexpected response (no {' or '.join(keys)} list)")

    def _get(self, path: str, missing_ok: bool = False):
        resp = request(self.transport, "GET", f"{self.url}{path}", self.headers, sleep=self.sleep)
        if resp.status == 401:
            raise Unauthorized(f"Fleet rejected the API token: {error_message(resp)}")
        if resp.status == 404 and missing_ok:
            return _NOT_FOUND
        if resp.status == 402:
            raise ApiError("Fleet says this needs Fleet Premium (Apple Business integration)")
        if resp.status != 200:
            raise ApiError(f"Fleet GET {path} failed ({resp.status}): {error_message(resp)}")
        try:
            return resp.json()
        except ValueError as e:
            raise ApiError(f"Fleet GET {path} returned invalid JSON") from e

    def tokens(self) -> list[MdmToken]:
        # Fleet renamed abm_tokens to ab_tokens; older servers only have the old path.
        keys = ("ab_tokens", "abm_tokens")
        raw = self._collection("/api/v1/fleet/ab_tokens", keys, missing_ok=True)
        if raw is None:
            raw = self._collection("/api/v1/fleet/abm_tokens", keys) or []
        out = []
        for t in raw:
            problems = []
            if t.get("terms_expired"):
                problems.append("Apple's terms changed: accept them in Apple Business, or devices stop syncing")
            if t.get("token_invalid"):
                problems.append("Fleet says the token is invalid: download a new one from Apple Business")
            name = " / ".join(x for x in (t.get("org_name"), t.get("apple_id")) if x) or f"token {t.get('id')}"
            uuid = t.get("mdm_server_uuid")
            out.append(
                MdmToken(
                    name=name,
                    server_id=normalize_server_id(str(uuid)) if uuid else None,
                    renew_date=_parse_time(t.get("renew_date")),
                    problems=problems,
                )
            )
        return out

    def hosts(self) -> dict[str, MdmHost]:
        out: dict[str, MdmHost] = {}
        page = 0
        while True:
            # Sorted by ID so pages stay in a fixed order; new hosts land on the last page.
            query = urllib.parse.urlencode(
                {"page": page, "per_page": PER_PAGE, "order_key": "id", "disable_failing_policies": "true"}
            )
            batch = self._collection(f"/api/v1/fleet/hosts?{query}", ("hosts",)) or []
            for h in batch:
                host = _host(h)
                if host:
                    out[host.serial] = host
            if len(batch) < PER_PAGE:
                return out
            page += 1

    def host(self, serial: str) -> MdmHost | None:
        """One host by serial number, or None if Fleet has none."""
        path = f"/api/v1/fleet/hosts/identifier/{urllib.parse.quote(serial, safe='')}"
        data = self._get(path, missing_ok=True)
        if data is _NOT_FOUND:
            return None
        if not isinstance(data, dict) or not isinstance(data.get("host"), dict):
            raise ApiError(f"Fleet GET {path} returned an unexpected response (no host)")
        found = _host(data["host"])
        # The identifier can also match a hostname or UUID; only a serial match counts.
        return found if found and found.serial == serial.upper() else None

    def view(self) -> MdmView:
        return MdmView("Fleet", {"Mac", "iPhone", "iPad", "iPod"}, self.tokens(), self.hosts(), lookup=self.host)


def _host(h: dict) -> MdmHost | None:
    serial = str(h.get("hardware_serial") or "").upper()
    if h.get("platform") not in APPLE_PLATFORMS or not serial:
        return None
    mdm = h.get("mdm") if isinstance(h.get("mdm"), dict) else {}
    return MdmHost(
        serial=serial,
        enrollment=ENROLLMENT.get(mdm.get("enrollment_status") or "", None),
        profile_error=bool(mdm.get("dep_profile_error")),
        group=h.get("fleet_name") or h.get("team_name") or "",
    )
