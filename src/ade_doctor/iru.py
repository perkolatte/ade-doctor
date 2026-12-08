"""Iru (formerly Kandji) adapter: ADE integrations, the devices they have from Apple
Business, and the device list for devices enrolled some other way.

Auth is an API token (Settings > Access) with permission to read ADE integrations,
ADE devices and devices. The API URL is the one shown there, e.g. https://acme.api.kandji.io.
"""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime, timezone

from .http import ApiError, Transport, Unauthorized, error_message, request, urllib_transport
from .mdm import MdmHost, MdmToken, MdmView, normalize_server_id

DEVICE_PAGE = 300  # the API's hard limit for /api/v1/devices
FAMILIES = {"Mac", "iPhone", "iPad", "AppleTV"}  # the platforms Iru's device API lists


def _parse_time(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as e:
        raise ApiError(f"Iru returned an access_token_expiry that isn't a date: {value!r}") from e
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class IruClient:
    def __init__(self, url: str, token: str, transport: Transport = urllib_transport, sleep=time.sleep):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ApiError(f"IRU_API_URL must start with https:// so the API token isn't sent in the clear: {url}")
        self.url = url.rstrip("/")
        self.headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        self.transport, self.sleep = transport, sleep

    def _get(self, path: str):
        resp = request(self.transport, "GET", f"{self.url}{path}", self.headers, sleep=self.sleep)
        if resp.status == 401:
            raise Unauthorized(f"Iru rejected the API token: {error_message(resp)}")
        if resp.status == 403:
            raise ApiError(
                f"Iru GET {path} was refused (403): the API token needs permission to read "
                "ADE integrations, ADE devices and devices"
            )
        if resp.status != 200:
            raise ApiError(f"Iru GET {path} failed ({resp.status}): {error_message(resp)}")
        try:
            return resp.json()
        except ValueError as e:
            raise ApiError(f"Iru GET {path} returned invalid JSON") from e

    def _follow(self, path: str) -> list[dict]:
        """A count/next/results list, following `next` but only ever on our own API host."""
        out: list[dict] = []
        seen: set[str] = set()
        nxt: str | None = path
        while nxt:
            if nxt in seen:
                raise ApiError(f"Iru pagination looped back to {nxt}")
            seen.add(nxt)
            data = self._get(nxt)
            if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                raise ApiError(f"Iru GET {nxt} returned an unexpected response (no results list)")
            if not all(isinstance(r, dict) for r in data["results"]):
                raise ApiError(f"Iru GET {nxt} returned results that aren't objects")
            out += data["results"]
            link = data.get("next")
            if isinstance(link, str) and link:
                parts = urllib.parse.urlsplit(link)
                nxt = parts.path + (f"?{parts.query}" if parts.query else "")
            else:
                nxt = None
        return out

    def tokens(self) -> list[MdmToken]:
        out = []
        for t in self._follow("/api/v1/integrations/apple/ade"):
            problems = []
            status = t.get("status")
            if status and status != "SUCCESS":
                reason = f" ({t['status_reason']})" if t.get("status_reason") else ""
                problems.append(f"Iru reports the token as {status}{reason}: renew it in Iru")
            uuid = t.get("server_uuid")
            out.append(
                MdmToken(
                    name=t.get("server_name") or t.get("org_name") or f"integration {t.get('id')}",
                    server_id=normalize_server_id(str(uuid)) if uuid else None,
                    renew_date=_parse_time(t.get("access_token_expiry")),
                    problems=problems,
                )
            )
        return out

    def hosts(self) -> dict[str, MdmHost]:
        out: dict[str, MdmHost] = {}
        for d in self._follow("/api/v1/integrations/apple/ade/devices"):
            host = _ade_host(d)
            if host:
                out[host.serial] = host
        # Devices Iru manages that its ADE integrations don't list were enrolled another way.
        offset = 0
        while True:
            query = urllib.parse.urlencode({"limit": DEVICE_PAGE, "offset": offset})
            batch = self._devices(f"/api/v1/devices?{query}")
            for d in batch:
                host = _device_host(d)
                if host is None:
                    continue
                known = out.get(host.serial)
                if known is None:
                    out[host.serial] = host
                elif host.enrollment == "off":
                    # Unenrolled since the ADE list was read: keep its ADE fields, take the newer state.
                    known.enrollment = "off"
            if len(batch) < DEVICE_PAGE:
                return out
            offset += DEVICE_PAGE

    def _devices(self, path: str) -> list[dict]:
        data = self._get(path)
        if not isinstance(data, list) or not all(isinstance(d, dict) for d in data):
            raise ApiError(f"Iru GET {path} returned an unexpected response (not a list of devices)")
        return data

    def host(self, serial: str) -> MdmHost | None:
        """One device by serial number. The API matches partial serials, so only an exact match counts."""
        query = urllib.parse.urlencode({"serial_number": serial, "limit": DEVICE_PAGE})
        for d in self._devices(f"/api/v1/devices?{query}"):
            host = _device_host(d)
            if host and host.serial == serial.upper():
                return host
        return None

    def view(self) -> MdmView:
        return MdmView(
            "Iru",
            FAMILIES,
            self.tokens(),
            self.hosts(),
            lookup=self.host,
            key="iru",
            profile_term="Blueprint or Blueprint Routing",
        )


def _ade_host(d: dict) -> MdmHost | None:
    serial = str(d.get("serial_number") or "").upper()
    if not serial:
        return None
    mdm = d.get("mdm_device")
    if not isinstance(mdm, dict):
        enrollment = "pending"  # Iru: no mdm_device means it's awaiting enrollment
    elif mdm.get("is_removed"):
        enrollment = "off"
    else:
        enrollment = "automatic"
    last = d.get("last_assignment_status")
    account = d.get("dep_account") if isinstance(d.get("dep_account"), dict) else {}
    return MdmHost(
        serial=serial,
        enrollment=enrollment,
        profile_error=bool(last) and last != "SUCCESS",
        profile_missing=not (
            d.get("blueprint_id") or d.get("use_blueprint_routing") or d.get("override_dep_profile_id")
        ),
        group=str(account.get("server_name") or ""),
    )


def _device_host(d: dict) -> MdmHost | None:
    serial = str(d.get("serial_number") or "").upper()
    if not serial or d.get("platform") not in FAMILIES:
        return None
    if d.get("is_removed") or not d.get("mdm_enabled"):
        return MdmHost(serial=serial, enrollment="off", group=str(d.get("blueprint_name") or ""))
    return MdmHost(serial=serial, enrollment="manual", group=str(d.get("blueprint_name") or ""))
