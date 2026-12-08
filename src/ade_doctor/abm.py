"""Apple Business API client: devices, device management services, which devices
are assigned to which service, and (for --fix --apply) assigning devices.

Auth is OAuth 2 client credentials with a client assertion: a JWT signed with the
API account's P-256 private key (ES256), exchanged for a one-hour access token.
https://developer.apple.com/documentation/apple-school-and-business-manager-api/implementing-oauth-for-the-apple-school-manager-and-apple-business-api
"""

from __future__ import annotations

import base64
import json
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .http import ApiError, Response, Transport, Unauthorized, error_message, request, urllib_transport

API_URL = "https://api-business.apple.com"
TOKEN_URL = "https://account.apple.com/auth/oauth2/token"
ASSERTION_AUDIENCE = "https://account.apple.com/auth/oauth2/v2/token"  # differs from TOKEN_URL on purpose
SCOPE = "business.api"
PAGE_LIMIT = 100


@dataclass
class Device:
    id: str
    serial: str
    family: str  # Mac, iPhone, iPad, AppleTV, Vision, Watch, iPod
    model: str = ""
    status: str = ""  # ASSIGNED / UNASSIGNED
    order_number: str = ""
    added: str = ""  # addedToOrgDateTime
    released: bool = False


@dataclass
class Server:
    id: str
    name: str
    type: str = ""
    device_ids: set[str] = field(default_factory=set)


@dataclass
class Snapshot:
    devices: list[Device]
    servers: list[Server]

    def server_for(self) -> dict[str, Server]:
        """Device id -> the service it's assigned to (devices listed by one service only)."""
        conflicted = self.conflicts()
        return {d: s for s in self.servers for d in s.device_ids if d not in conflicted}

    def conflicts(self) -> dict[str, list[Server]]:
        """Devices more than one service lists, e.g. reassigned between our reads."""
        by_device: dict[str, list[Server]] = {}
        for s in self.servers:
            for d in s.device_ids:
                by_device.setdefault(d, []).append(s)
        return {d: ss for d, ss in by_device.items() if len(ss) > 1}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def client_assertion(client_id: str, key_id: str, private_key_pem: bytes, now: float | None = None) -> str:
    """The signed JWT Apple's token endpoint expects (ES256, raw r||s signature)."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    except ImportError as e:  # pragma: no cover - it's a declared dependency
        raise ApiError("The cryptography package is required: pip install cryptography") from e
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ApiError("The Apple Business API key must be a P-256 (prime256v1) EC private key")
    iat = int(now if now is not None else time.time())
    header = {"alg": "ES256", "kid": key_id}
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": ASSERTION_AUDIENCE,
        "iat": iat,
        "exp": iat + 600,  # Apple allows up to 180 days; a fresh one per run is enough
        "jti": str(uuid.uuid4()),
    }
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(claims).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{_b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class AbmClient:
    def __init__(
        self,
        client_id: str,
        key_id: str,
        private_key_pem: bytes,
        api_url: str = API_URL,
        token_url: str = TOKEN_URL,
        transport: Transport = urllib_transport,
        sleep=time.sleep,
    ):
        self.client_id, self.key_id, self.key = client_id, key_id, private_key_pem
        self.api_url, self.token_url = api_url.rstrip("/"), token_url
        self.transport, self.sleep = transport, sleep
        self._token: str | None = None

    @classmethod
    def from_key_file(cls, client_id: str, key_id: str, key_path: Path, **kw) -> AbmClient:
        return cls(client_id, key_id, Path(key_path).read_bytes(), **kw)

    def _fetch_token(self) -> str:
        form = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": client_assertion(self.client_id, self.key_id, self.key),
            "scope": SCOPE,
        }
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        resp = request(
            self.transport, "POST", self.token_url, headers, urllib.parse.urlencode(form).encode(), sleep=self.sleep
        )
        if resp.status != 200:
            raise Unauthorized(f"Apple Business token request failed ({resp.status}): {error_message(resp)}")
        try:
            data = resp.json()
        except ValueError:
            data = None
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            raise ApiError("Apple Business token response had no access_token")
        return token

    def _call(self, method: str, url: str, body: dict | None = None, ok: tuple[int, ...] = (200,)) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        for fresh in (False, True):
            if self._token is None:
                self._token = self._fetch_token()
            headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            resp: Response = request(self.transport, method, url, headers, data, sleep=self.sleep)
            if resp.status == 401 and not fresh:
                self._token = None  # tokens last an hour; get a new one once
                continue
            if resp.status == 401:
                raise Unauthorized(f"Apple Business API rejected the token: {error_message(resp)}")
            if resp.status == 403 and method != "GET":
                raise ApiError(
                    f"{method} {url} was refused (403): the API account needs a role that can "
                    f"assign devices: {error_message(resp)}"
                )
            if resp.status not in ok:
                raise ApiError(f"{method} {url} failed ({resp.status}): {error_message(resp)}")
            try:
                page = resp.json()
            except ValueError:
                page = None
            if not isinstance(page, dict):
                raise ApiError(f"{method} {url} returned something other than a JSON object")
            return page
        raise AssertionError("unreachable")

    def _get(self, url: str) -> dict:
        return self._call("GET", url)

    def _get_all(self, path: str) -> list[dict]:
        """Follow links.next until the last page. A malformed page is an error, not an
        empty one: a partial inventory would make the report miss devices."""
        sep = "&" if "?" in path else "?"
        url: str | None = f"{self.api_url}{path}{sep}limit={PAGE_LIMIT}"
        items: list[dict] = []
        seen: set[str] = set()
        while url:
            if url in seen:
                raise ApiError(f"Apple Business pagination looped back to {url}")
            seen.add(url)
            page = self._get(url)
            data = page.get("data")
            if not isinstance(data, list) or not all(
                isinstance(r, dict) and isinstance(r.get("id"), str) for r in data
            ):
                raise ApiError(f"GET {url} returned a page without a list of records in data")
            items += data
            url = self._next_url(page)
        return items

    def _next_url(self, page: dict) -> str | None:
        """The next page's URL, always on our API host so the token can't be sent elsewhere.

        Only the path and query of links.next are used: Apple's own docs show next links on a
        different host than the API's (api-business.apple, not api-business.apple.com).
        """
        links = page.get("links") if isinstance(page.get("links"), dict) else {}
        paging = (page.get("meta") or {}).get("paging") if isinstance(page.get("meta"), dict) else None
        cursor = paging.get("nextCursor") if isinstance(paging, dict) else None
        nxt = links.get("next")
        if isinstance(nxt, str) and nxt:
            parts = urllib.parse.urlsplit(nxt)
            base = urllib.parse.urlsplit(self.api_url)
            return urllib.parse.urlunsplit((base.scheme, base.netloc, parts.path, parts.query, ""))
        if cursor:
            raise ApiError("Apple Business returned a nextCursor without a links.next URL; not guessing the next page")
        return None

    def devices(self) -> list[Device]:
        out = []
        for d in self._get_all("/v1/orgDevices"):
            a = d.get("attributes")
            if not isinstance(a, dict) or not isinstance(a.get("productFamily"), str):
                # Skipping it would silently drop a device from the report.
                raise ApiError(f"Apple Business returned device {d['id']} without its attributes")
            out.append(
                Device(
                    id=d["id"],
                    serial=str(a.get("serialNumber") or d["id"]),
                    family=a.get("productFamily") or "",
                    model=a.get("deviceModel") or "",
                    status=a.get("status") or "",
                    order_number=a.get("orderNumber") or "",
                    added=a.get("addedToOrgDateTime") or "",
                    released=bool(a.get("releasedFromOrgDateTime")),
                )
            )
        return out

    def servers(self) -> list[Server]:
        out = []
        for s in self._get_all("/v1/mdmServers"):
            a = s.get("attributes") if isinstance(s.get("attributes"), dict) else {}
            server = Server(s["id"], a.get("serverName") or s["id"], a.get("serverType") or "")
            linkage = self._get_all(f"/v1/mdmServers/{urllib.parse.quote(s['id'])}/relationships/devices")
            server.device_ids = {d["id"] for d in linkage}
            out.append(server)
        return out

    def snapshot(self) -> Snapshot:
        return Snapshot(self.devices(), self.servers())

    def assign(self, server_id: str, device_ids: list[str]) -> Activity:
        """Assign devices to a device management service. Apple processes it in the background."""
        body = {
            "data": {
                "type": "orgDeviceActivities",
                "attributes": {"activityType": "ASSIGN_DEVICES"},
                "relationships": {
                    "mdmServer": {"data": {"type": "mdmServers", "id": server_id}},
                    "devices": {"data": [{"type": "orgDevices", "id": d} for d in device_ids]},
                },
            }
        }
        return _activity(self._call("POST", f"{self.api_url}/v1/orgDeviceActivities", body, ok=(200, 201)))

    def activity(self, activity_id: str) -> Activity:
        return _activity(self._get(f"{self.api_url}/v1/orgDeviceActivities/{urllib.parse.quote(activity_id)}"))


@dataclass
class Activity:
    id: str
    status: str  # COMPLETED, IN_PROGRESS, STOPPED, FAILED
    sub_status: str = ""  # e.g. COMPLETED_WITH_SUCCESS, COMPLETED_WITH_FAILURE
    log_url: str = ""  # CSV of per-device results, once completed

    @property
    def finished(self) -> bool:
        return self.status in ("COMPLETED", "STOPPED", "FAILED")

    @property
    def succeeded(self) -> bool:
        return self.status == "COMPLETED" and self.sub_status in ("", "COMPLETED", "COMPLETED_WITH_SUCCESS")


def _activity(page: dict) -> Activity:
    data = page.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("id"), str):
        raise ApiError("Apple Business returned an activity without an id")
    a = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
    return Activity(
        data["id"], str(a.get("status") or ""), str(a.get("subStatus") or ""), str(a.get("downloadUrl") or "")
    )
