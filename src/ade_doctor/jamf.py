"""Jamf Pro adapter: Automated Device Enrollment instances, the devices each one has
from Apple Business, and the enrolled computers and mobile devices.

Auth is an API client (OAuth client credentials). Its API role needs:
Read Device Enrollment Program Instances, Read Computers, Read Mobile Devices.
https://developer.jamf.com/jamf-pro/docs/client-credentials
"""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime, timezone

from .http import ApiError, Transport, Unauthorized, error_message, request, urllib_transport
from .mdm import MdmHost, MdmToken, MdmView, normalize_server_id

PAGE_SIZE = 100
FAMILIES = {"Mac", "iPhone", "iPad", "iPod", "AppleTV", "Vision"}
PERSONAL = {"UserEnrollment", "AccountDrivenUserEnrollment"}


def _parse_date(value) -> datetime | None:
    """tokenExpirationDate: a date ("2027-10-30") in Jamf's examples; a date-time is accepted too."""
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as e:
        raise ApiError(f"Jamf Pro returned a tokenExpirationDate that isn't a date: {value!r}") from e
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _no_prestage(value) -> bool:
    return value in (None, "", "-1", -1)


class JamfClient:
    def __init__(
        self,
        url: str,
        client_id: str,
        client_secret: str,
        transport: Transport = urllib_transport,
        sleep=time.sleep,
    ):
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ApiError(f"JAMF_URL must start with https:// so credentials aren't sent in the clear: {url}")
        self.url = url.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.transport, self.sleep = transport, sleep
        self._token: str | None = None
        self._instances: list[dict] | None = None

    def _fetch_token(self) -> str:
        form = {"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.client_secret}
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        resp = request(
            self.transport,
            "POST",
            f"{self.url}/api/v1/oauth/token",
            headers,
            urllib.parse.urlencode(form).encode(),
            sleep=self.sleep,
        )
        if resp.status in (400, 401):
            raise Unauthorized(f"Jamf Pro rejected the API client: {error_message(resp)}")
        if resp.status != 200:
            raise ApiError(f"Jamf Pro token request failed ({resp.status}): {error_message(resp)}")
        try:
            data = resp.json()
        except ValueError:
            data = None
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise ApiError("Jamf Pro token response had no access_token")
        return token

    def _get(self, path: str) -> dict:
        for fresh in (False, True):
            if self._token is None:
                self._token = self._fetch_token()
            headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
            resp = request(self.transport, "GET", f"{self.url}{path}", headers, sleep=self.sleep)
            if resp.status == 401 and not fresh:
                self._token = None  # the token's lifetime is set per API client; get a new one once
                continue
            if resp.status == 401:
                raise Unauthorized(f"Jamf Pro rejected the access token: {error_message(resp)}")
            if resp.status == 403:
                raise ApiError(
                    f"Jamf Pro GET {path} was refused (403): the API client's role needs Read Device Enrollment "
                    "Program Instances, Read Computers and Read Mobile Devices"
                )
            if resp.status != 200:
                raise ApiError(f"Jamf Pro GET {path} failed ({resp.status}): {error_message(resp)}")
            try:
                data = resp.json()
            except ValueError as e:
                raise ApiError(f"Jamf Pro GET {path} returned invalid JSON") from e
            if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                raise ApiError(f"Jamf Pro GET {path} returned an unexpected response (no results list)")
            if not all(isinstance(r, dict) for r in data["results"]):
                raise ApiError(f"Jamf Pro GET {path} returned results that aren't objects")
            return data
        raise AssertionError("unreachable")

    def _pages(self, path: str, params: list[tuple[str, str]]) -> list[dict]:
        """Every result of a page/page-size endpoint, stopping at totalCount."""
        out: list[dict] = []
        page = 0
        while True:
            query = urllib.parse.urlencode(params + [("page", str(page)), ("page-size", str(PAGE_SIZE))])
            data = self._get(f"{path}?{query}")
            batch = data["results"]
            out += batch
            total = data.get("totalCount")
            done = len(out) >= total if isinstance(total, int) else len(batch) < PAGE_SIZE
            if done or not batch:
                return out
            page += 1

    def instances(self) -> list[dict]:
        if self._instances is None:
            self._instances = self._pages("/api/v1/device-enrollments", [("sort", "id:asc")])
        return self._instances

    def tokens(self) -> list[MdmToken]:
        out = []
        for i in self.instances():
            uuid = i.get("serverUuid")
            label = " / ".join(x for x in (i.get("name"), i.get("serverName")) if x) or f"instance {i.get('id')}"
            out.append(
                MdmToken(
                    name=label,
                    server_id=normalize_server_id(str(uuid)) if uuid else None,
                    renew_date=_parse_date(i.get("tokenExpirationDate")),
                )
            )
        return out

    def hosts(self) -> dict[str, MdmHost]:
        out: dict[str, MdmHost] = {}
        # What each ADE instance has from Apple Business: in Jamf but not enrolled yet = pending.
        for inst in self.instances():
            path = f"/api/v1/device-enrollments/{urllib.parse.quote(str(inst.get('id')), safe='')}/devices"
            for d in self._get(path)["results"]:
                serial = str(d.get("serialNumber") or "").upper()
                if not serial:
                    continue
                sync = d.get("syncState") if isinstance(d.get("syncState"), dict) else {}
                status = str(sync.get("syncStatus") or "")
                out[serial] = MdmHost(
                    serial=serial,
                    enrollment="pending",
                    profile_missing=_no_prestage(d.get("prestageId")),
                    profile_error=bool(status) and "SUCCESS" not in status and bool(sync.get("failureCount")),
                    group=str(inst.get("name") or ""),
                )
        for c in self._pages("/api/v4/computers-inventory", [("section", "GENERAL"), ("section", "HARDWARE")]):
            self._merge(out, _computer(c))
        for m in self._pages(
            "/api/v2/mobile-devices/detail",
            [("section", "GENERAL"), ("section", "HARDWARE"), ("sort", "serialNumber:asc")],
        ):
            self._merge(out, _mobile(m))
        return out

    @staticmethod
    def _merge(out: dict[str, MdmHost], found: tuple[str, str | None] | None) -> None:
        if found is None:
            return
        serial, enrollment = found
        if serial in out:
            out[serial].enrollment = enrollment
        else:
            out[serial] = MdmHost(serial=serial, enrollment=enrollment)

    def host(self, serial: str) -> MdmHost | None:
        """A computer or mobile device by serial number, for one the inventory pages may have skipped."""
        serial = serial.upper()
        query = urllib.parse.urlencode(
            [
                ("section", "GENERAL"),
                ("section", "HARDWARE"),
                ("filter", f'hardware.serialNumber=="{serial}"'),
                ("page-size", "1"),
            ]
        )
        for c in self._get(f"/api/v4/computers-inventory?{query}")["results"]:
            found = _computer(c)
            if found and found[0] == serial:
                return MdmHost(serial=found[0], enrollment=found[1])
        query = urllib.parse.urlencode(
            [
                ("section", "GENERAL"),
                ("section", "HARDWARE"),
                ("filter", f'serialNumber=="{serial}"'),  # mobile filters use the bare field name
                ("page-size", "1"),
            ]
        )
        for m in self._get(f"/api/v2/mobile-devices/detail?{query}")["results"]:
            found = _mobile(m)
            if found and found[0] == serial:
                return MdmHost(serial=found[0], enrollment=found[1])
        return None

    def view(self) -> MdmView:
        return MdmView(
            "Jamf Pro",
            FAMILIES,
            self.tokens(),
            self.hosts(),
            lookup=self.host,
            key="jamf",
            profile_term="PreStage enrollment",
        )


def _section(record: dict, name: str) -> dict:
    value = record.get(name)
    return value if isinstance(value, dict) else {}


def _computer(c: dict) -> tuple[str, str | None] | None:
    serial = str(_section(c, "hardware").get("serialNumber") or "").upper()
    if not serial:
        return None
    general = _section(c, "general")
    managed = _section(general, "remoteManagement").get("managed")
    if managed is False:
        return serial, "off"
    if managed is None:
        return serial, None
    return serial, "automatic" if general.get("enrolledViaAutomatedDeviceEnrollment") else "manual"


def _mobile(m: dict) -> tuple[str, str | None] | None:
    serial = str(_section(m, "hardware").get("serialNumber") or "").upper()
    if not serial:
        return None
    general = _section(m, "general")
    if general.get("managed") is False:
        return serial, "off"
    if general.get("deviceOwnershipType") in PERSONAL:
        return serial, "personal"
    if _section(general, "enrollmentMethodPrestage").get("mobileDevicePrestageId"):
        return serial, "automatic"
    # Automated enrollment always supervises an iPhone or iPad, so an unsupervised device
    # enrollment was manual. Supervised without a PreStage could be Apple Configurator: unknown.
    if general.get("appleEnrollmentType") == "device":
        return serial, "manual"
    return serial, None
