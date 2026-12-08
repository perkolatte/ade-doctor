"""An in-process fake of the Apple Business API, Fleet, Jamf Pro and Iru, for --demo and the tests.

It answers the same paths and JSON shapes as the real APIs (with small pages so
pagination is exercised) and checks the client assertion's signature and claims.
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .abm import ASSERTION_AUDIENCE, SCOPE
from .http import Response

ABM_URL = "https://api-business.demo.invalid"
TOKEN_URL = "https://account.demo.invalid/auth/oauth2/token"
FLEET_URL = "https://fleet.demo.invalid"
JAMF_URL = "https://jamf.demo.invalid"
JAMF_CLIENT_ID, JAMF_SECRET = "jamf-demo-client", "jamf-demo-secret"
IRU_URL = "https://demo.api.iru.invalid"
IRU_TOKEN = "iru-demo-token"
CLIENT_ID = "BUSINESSAPI.00000000-0000-0000-0000-000000000000"
KEY_ID = "demo-key"
FLEET_SERVICE = "1F97349736CF4614A94F624E705841AD"
JAMF_SERVICE = "6A1C0E5B9D2F4E7A8B3C1D0E9F8A7B6C"
IRU_SERVICE = "0D7FDA7F19A74DDF992B89DBCD2D9DAB"
PAGE = 3  # small on purpose


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def device(serial, family, model, status="ASSIGNED", order="", added="2026-11-02T17:00:00Z", released=None):
    return {
        "type": "orgDevices",
        "id": serial,
        "attributes": {
            "serialNumber": serial,
            "productFamily": family,
            "deviceModel": model,
            "status": status,
            "orderNumber": order,
            "addedToOrgDateTime": added,
            "releasedFromOrgDateTime": released,
        },
    }


def fleet_host(serial, status, platform="darwin", profile_error=False, fleet="💻 Workstations"):
    return {
        "hardware_serial": serial,
        "platform": platform,
        "fleet_name": fleet,
        "mdm": {"enrollment_status": status, "dep_profile_error": profile_error},
    }


def jamf_ade_device(serial, prestage="1", sync="ASSIGN_SUCCESS", failures=0):
    return {
        "serialNumber": serial,
        "prestageId": prestage,
        "profileStatus": "ASSIGNED" if prestage else "EMPTY",
        "syncState": {"serialNumber": serial, "syncStatus": sync, "failureCount": failures},
    }


def jamf_computer(serial, managed=True, ade=True):
    return {
        "id": serial,
        "general": {"remoteManagement": {"managed": managed}, "enrolledViaAutomatedDeviceEnrollment": ade},
        "hardware": {"serialNumber": serial},
    }


def jamf_mobile(serial, managed=True, prestage="2", ownership="Institutional", enrollment_type="supervised"):
    return {
        "mobileDeviceId": serial,
        "deviceType": "iOS",
        "general": {
            "managed": managed,
            "deviceOwnershipType": ownership,
            "appleEnrollmentType": enrollment_type,
            "enrollmentMethodPrestage": {"mobileDevicePrestageId": prestage, "profileName": "Staff"},
        },
        "hardware": {"serialNumber": serial},
    }


def iru_ade_device(serial, family="Mac", enrolled=True, blueprint="bp-1", routing=False, last="SUCCESS"):
    return {
        "serial_number": serial,
        "device_family": family,
        "blueprint_id": blueprint,
        "use_blueprint_routing": routing,
        "override_dep_profile_id": None,
        "mdm_device": {"id": f"mdm-{serial}", "is_removed": False} if enrolled else None,
        "last_assignment_status": last,
        "dep_account": {"id": "dep-1", "server_name": "Iru"},
    }


def iru_device(serial, platform="Mac", mdm=True):
    return {
        "device_id": f"dev-{serial}",
        "serial_number": serial,
        "platform": platform,
        "mdm_enabled": mdm,
        "is_removed": False,
        "blueprint_name": "Staff",
    }


@dataclass
class FakeBackend:
    """State for one scenario. Call it as a Transport."""

    public_key: object | None = None  # verify assertions when set
    now: datetime = field(default_factory=lambda: datetime(2026, 12, 6, tzinfo=timezone.utc))
    devices: list[dict] = field(default_factory=list)
    services: dict[str, tuple[str, list[str]]] = field(default_factory=dict)  # id -> (name, serials)
    fleet_tokens: list[dict] = field(default_factory=list)
    fleet_hosts: list[dict] = field(default_factory=list)
    fleet_hidden_hosts: list[dict] = field(default_factory=list)  # missed by the list, found by lookup
    fleet_lookups: int = 0
    fleet_premium: bool = True
    fleet_tokens_path: str = "ab_tokens"  # "abm_tokens" to act like an older Fleet
    jamf_instances: list[dict] = field(default_factory=list)
    jamf_ade: dict[str, list[dict]] = field(default_factory=dict)  # instance id -> devices
    jamf_computers: list[dict] = field(default_factory=list)
    jamf_mobiles: list[dict] = field(default_factory=list)
    iru_tokens: list[dict] = field(default_factory=list)
    iru_ade: list[dict] = field(default_factory=list)
    iru_devices: list[dict] = field(default_factory=list)
    activities: dict[str, dict] = field(default_factory=dict)  # id -> {"server", "devices", "polls"}
    activity_polls: int = 1  # GETs an activity stays IN_PROGRESS before completing
    expire_after: int | None = None  # reject the access token after this many API calls (once)
    requests: list[str] = field(default_factory=list)
    _issued: int = 0
    _calls_since_token: int = 0

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        self.requests.append(f"{method} {url}")
        if url == TOKEN_URL:
            return self._token(body or b"")
        if url.startswith(ABM_URL):
            return self._abm(url, headers, method, body)
        if url.startswith(FLEET_URL):
            return self._fleet(url, headers)
        if url.startswith(JAMF_URL):
            return self._jamf(method, url, headers, body)
        if url.startswith(IRU_URL):
            return self._iru(url, headers)
        return _json(404, {"errors": [{"detail": f"unknown URL {url}"}]})

    # Apple Business ----------------------------------------------------------
    def _token(self, body: bytes) -> Response:
        form = dict(urllib.parse.parse_qsl(body.decode()))
        bad = self._check_assertion(form)
        if bad:
            return _json(400, {"error": "invalid_client", "error_description": bad})
        self._issued += 1
        self._calls_since_token = 0
        return _json(
            200, {"access_token": f"abm-{self._issued}", "token_type": "Bearer", "expires_in": 3600, "scope": SCOPE}
        )

    def _check_assertion(self, form: dict[str, str]) -> str | None:
        if form.get("grant_type") != "client_credentials" or form.get("scope") != SCOPE:
            return "bad grant_type or scope"
        if form.get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer":
            return "bad client_assertion_type"
        try:
            h, c, s = form["client_assertion"].split(".")
            header, claims = json.loads(_b64d(h)), json.loads(_b64d(c))
        except (KeyError, ValueError):
            return "malformed assertion"
        if not isinstance(header, dict) or not isinstance(claims, dict):
            return "malformed assertion"
        if not all(isinstance(claims.get(k), int) for k in ("iat", "exp")):
            return "iat and exp must be integers"
        if header.get("alg") != "ES256" or header.get("kid") != KEY_ID:
            return "bad alg or kid"
        if claims.get("sub") != form.get("client_id") or claims.get("aud") != ASSERTION_AUDIENCE:
            return "bad sub or aud"
        if not claims.get("jti") or not claims.get("exp", 0) > claims.get("iat", 0):
            return "bad jti, iat or exp"
        if self.public_key is not None:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

            raw = _b64d(s)
            if len(raw) != 64:
                return "signature is not raw r||s"
            sig = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
            try:
                self.public_key.verify(sig, f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                return "bad signature"
        return None

    def _abm(self, url: str, headers: dict[str, str], method: str = "GET", body: bytes | None = None) -> Response:
        if not headers.get("Authorization", "").startswith("Bearer abm-"):
            return _json(401, {"errors": [{"status": "401", "title": "Unauthorized"}]})
        self._calls_since_token += 1
        if self.expire_after is not None and self._calls_since_token > self.expire_after:
            self.expire_after = None
            return _json(401, {"errors": [{"status": "401", "title": "Token expired"}]})
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path
        if path == "/v1/orgDeviceActivities" and method == "POST":
            return self._create_activity(body or b"")
        if path.startswith("/v1/orgDeviceActivities/"):
            return self._get_activity(urllib.parse.unquote(path.rsplit("/", 1)[1]))
        if path == "/v1/orgDevices":
            return self._page(url, self.devices, query)
        if path == "/v1/mdmServers":
            items = [
                {"type": "mdmServers", "id": sid, "attributes": {"serverName": name, "serverType": "MDM"}}
                for sid, (name, _) in self.services.items()
            ]
            return self._page(url, items, query)
        prefix, suffix = "/v1/mdmServers/", "/relationships/devices"
        if path.startswith(prefix) and path.endswith(suffix):
            sid = urllib.parse.unquote(path[len(prefix) : -len(suffix)])
            if sid not in self.services:
                return _json(404, {"errors": [{"detail": "not found"}]})
            return self._page(url, [{"type": "orgDevices", "id": s} for s in self.services[sid][1]], query)
        return _json(404, {"errors": [{"detail": "not found"}]})

    def _create_activity(self, body: bytes) -> Response:
        try:
            data = json.loads(body)["data"]
            assert data["type"] == "orgDeviceActivities"
            assert data["attributes"]["activityType"] == "ASSIGN_DEVICES"
            server = data["relationships"]["mdmServer"]["data"]
            assert server["type"] == "mdmServers"
            devices = data["relationships"]["devices"]["data"]
            assert devices and all(d["type"] == "orgDevices" for d in devices)
        except (ValueError, KeyError, TypeError, AssertionError):
            return _json(400, {"errors": [{"detail": "malformed orgDeviceActivities request"}]})
        sid, ids = server["id"], [d["id"] for d in devices]
        known = {d["id"] for d in self.devices}
        if sid not in self.services or not set(ids) <= known:
            return _json(409, {"errors": [{"detail": "invalid device management service ID or device"}]})
        aid = f"act-{len(self.activities) + 1}"
        self.activities[aid] = {"server": sid, "devices": ids, "polls": 0}
        for d in self.devices:
            if d["id"] in ids:
                d["attributes"]["status"] = "ASSIGNED"
        self.services[sid][1].extend(i for i in ids if i not in self.services[sid][1])
        return _json(201, self._activity_body(aid, "IN_PROGRESS", "SUBMITTED"))

    def _get_activity(self, aid: str) -> Response:
        act = self.activities.get(aid)
        if act is None:
            return _json(404, {"errors": [{"detail": "not found"}]})
        act["polls"] += 1
        if act["polls"] <= self.activity_polls:
            return _json(200, self._activity_body(aid, "IN_PROGRESS", "PROCESSING"))
        return _json(200, self._activity_body(aid, "COMPLETED", "COMPLETED_WITH_SUCCESS"))

    @staticmethod
    def _activity_body(aid: str, status: str, sub: str) -> dict:
        attrs = {"status": status, "subStatus": sub, "createdDateTime": "2026-12-06T00:00:00Z"}
        if status == "COMPLETED":
            attrs["downloadUrl"] = f"https://logs.demo.invalid/{aid}.csv"
        return {"data": {"type": "orgDeviceActivities", "id": aid, "attributes": attrs}}

    def _page(self, url: str, items: list[dict], query: dict[str, str]) -> Response:
        limit = min(int(query.get("limit", PAGE)), PAGE)
        start = int(query.get("cursor", "0"))
        chunk = items[start : start + limit]
        body: dict = {"data": chunk, "links": {"self": url}, "meta": {"paging": {"limit": limit}}}
        if start + limit < len(items):
            nxt = dict(query, cursor=str(start + limit))
            body["links"]["next"] = f"{url.split('?')[0]}?{urllib.parse.urlencode(nxt)}"
            body["meta"]["paging"]["nextCursor"] = str(start + limit)
        return _json(200, body)

    # Fleet -------------------------------------------------------------------
    def _fleet(self, url: str, headers: dict[str, str]) -> Response:
        if headers.get("Authorization") != "Bearer fleet-demo-token":
            return _json(401, {"message": "Authentication required", "errors": [{"reason": "invalid token"}]})
        parts = urllib.parse.urlsplit(url)
        path, query = parts.path, dict(urllib.parse.parse_qsl(parts.query))
        if path in ("/api/v1/fleet/ab_tokens", "/api/v1/fleet/abm_tokens"):
            if path.rsplit("/", 1)[1] != self.fleet_tokens_path:
                return _json(404, {"message": "not found"})
            if not self.fleet_premium:
                return _json(402, {"message": "Requires Fleet Premium license"})
            return _json(200, {self.fleet_tokens_path: self.fleet_tokens})
        if path == "/api/v1/fleet/hosts":
            page, per = int(query.get("page", 0)), int(query.get("per_page", 100))
            return _json(200, {"hosts": self.fleet_hosts[page * per : (page + 1) * per]})
        if path.startswith("/api/v1/fleet/hosts/identifier/"):
            self.fleet_lookups += 1
            ident = urllib.parse.unquote(path.rsplit("/", 1)[1])
            for h in self.fleet_hosts + self.fleet_hidden_hosts:
                if ident in (h.get("hardware_serial"), h.get("hostname")):
                    return _json(200, {"host": h})
        return _json(404, {"message": "not found"})

    # Jamf Pro ----------------------------------------------------------------
    def _jamf(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        parts = urllib.parse.urlsplit(url)
        path = parts.path
        if path == "/api/v1/oauth/token" and method == "POST":
            form = dict(urllib.parse.parse_qsl((body or b"").decode()))
            if form != {"grant_type": "client_credentials", "client_id": JAMF_CLIENT_ID, "client_secret": JAMF_SECRET}:
                return _json(401, {"error": "invalid_client", "error_description": "Client authentication failed"})
            return _json(200, {"access_token": "jamf-1", "token_type": "Bearer", "expires_in": 60, "scope": ""})
        if headers.get("Authorization") != "Bearer jamf-1":
            return _json(401, {"httpStatus": 401, "errors": [{"code": "INVALID_TOKEN", "description": "Unauthorized"}]})
        query = urllib.parse.parse_qs(parts.query)
        if path == "/api/v1/device-enrollments":
            return self._jamf_page(self.jamf_instances, query)
        prefix = "/api/v1/device-enrollments/"
        if path.startswith(prefix) and path.endswith("/devices"):
            iid = urllib.parse.unquote(path[len(prefix) : -len("/devices")])
            if iid not in self.jamf_ade:
                return _json(404, {"httpStatus": 404, "errors": []})
            items = self.jamf_ade[iid]
            return _json(200, {"totalCount": len(items), "results": items})
        if path == "/api/v4/computers-inventory":
            items = self.jamf_computers
            for f in query.get("filter", []):
                want = f.split("==", 1)[1].strip('"')
                items = [c for c in items if c["hardware"]["serialNumber"] == want]
            return self._jamf_page(items, query)
        if path == "/api/v2/mobile-devices/detail":
            items = self.jamf_mobiles
            for f in query.get("filter", []):
                field, want = f.split("==", 1)
                assert field == "serialNumber", f"unsupported mobile filter field {field}"
                items = [m for m in items if m["hardware"]["serialNumber"] == want.strip('"')]
            return self._jamf_page(items, query)
        return _json(404, {"httpStatus": 404, "errors": []})

    @staticmethod
    def _jamf_page(items: list[dict], query: dict[str, list[str]]) -> Response:
        page = int(query.get("page", ["0"])[0])
        size = min(int(query.get("page-size", ["100"])[0]), PAGE)
        return _json(200, {"totalCount": len(items), "results": items[page * size : (page + 1) * size]})

    # Iru ---------------------------------------------------------------------
    def _iru(self, url: str, headers: dict[str, str]) -> Response:
        if headers.get("Authorization") != f"Bearer {IRU_TOKEN}":
            return _json(401, {"detail": "Authentication credentials were not provided."})
        parts = urllib.parse.urlsplit(url)
        path, query = parts.path, dict(urllib.parse.parse_qsl(parts.query))
        if path == "/api/v1/integrations/apple/ade":
            return self._iru_page(url, self.iru_tokens, query)
        if path == "/api/v1/integrations/apple/ade/devices":
            return self._iru_page(url, self.iru_ade, query)
        if path == "/api/v1/devices":
            items = self.iru_devices
            if "serial_number" in query:  # the real API matches partial serials
                items = [d for d in items if query["serial_number"] in d["serial_number"]]
            limit, offset = min(int(query.get("limit", 300)), 300), int(query.get("offset", 0))
            return _json(200, items[offset : offset + limit])
        return _json(404, {"detail": "Not found."})

    @staticmethod
    def _iru_page(url: str, items: list[dict], query: dict[str, str]) -> Response:
        start = int(query.get("offset", 0))
        nxt = None
        if start + PAGE < len(items):
            nxt = f"{url.split('?')[0]}?{urllib.parse.urlencode(dict(query, offset=start + PAGE, limit=PAGE))}"
        return _json(200, {"count": len(items), "next": nxt, "previous": None, "results": items[start : start + PAGE]})


def _json(status: int, data) -> Response:
    return Response(status, {"content-type": "application/json"}, json.dumps(data).encode())


def scenario(public_key=None) -> FakeBackend:
    """A small org with one of each problem ade-doctor finds."""
    b = FakeBackend(public_key=public_key)
    b.devices = [
        device("C02FLEET0001", "Mac", "MacBook Pro 14-inch", order="ORD-1001"),
        device("C02FLEET0002", "Mac", "MacBook Air 13-inch", order="ORD-1001"),
        device("C02NOSVC0003", "Mac", "MacBook Air 13-inch", status="UNASSIGNED", order="ORD-1002"),
        device("DMPMISS00004", "iPad", "iPad Air 11-inch", order="ORD-1002"),
        device("C02PROF00005", "Mac", "Mac mini", order="ORD-1003"),
        device("F2LMANU00006", "iPhone", "iPhone 17", order="ORD-1003"),
        device("DY3ATV000007", "AppleTV", "Apple TV 4K", order="ORD-1004"),
        device("C02JAMF00008", "Mac", "iMac 24-inch", order="ORD-1004"),
        device("H4WWATCH0009", "Watch", "Apple Watch Series 11", status="UNASSIGNED"),
        device("C02GONE00010", "Mac", "MacBook Pro 16-inch", status="UNASSIGNED", released="2026-10-01T00:00:00Z"),
        device("C02NOPS00012", "Mac", "MacBook Pro 14-inch", order="ORD-1005"),
        device("DMPIRU000013", "iPad", "iPad Pro 13-inch", order="ORD-1006"),
        device("C02IRU000014", "Mac", "MacBook Air 15-inch", order="ORD-1006"),
    ]
    b.services = {
        FLEET_SERVICE: (
            "Fleet",
            ["C02FLEET0001", "C02FLEET0002", "DMPMISS00004", "C02PROF00005", "F2LMANU00006", "DY3ATV000007"],
        ),
        JAMF_SERVICE: ("Jamf Pro", ["C02JAMF00008", "C02NOPS00012"]),
        IRU_SERVICE: ("Iru", ["DMPIRU000013", "C02IRU000014"]),
    }
    renew = (b.now + timedelta(days=12)).strftime("%Y-%m-%dT%H:%M:%SZ")
    b.fleet_tokens = [
        {
            "id": 1,
            "apple_id": "ade@example.com",
            "org_name": "Example Inc.",
            "mdm_server_uuid": "1f973497-36cf-4614-a94f-624e705841ad",
            "renew_date": renew,
            "terms_expired": False,
            "token_invalid": False,
        }
    ]
    b.fleet_hosts = [
        fleet_host("C02FLEET0001", "On (automatic)"),
        fleet_host("C02FLEET0002", "Pending"),
        fleet_host("C02PROF00005", "Pending", profile_error=True),
        fleet_host("F2LMANU00006", "On (manual)", platform="ios", fleet="📱 iPhones"),
        fleet_host("C02OLD000011", "Pending"),
        {"hardware_serial": "", "platform": "ubuntu", "mdm": {}},
    ]
    b.jamf_instances = [
        {
            "id": "1",
            "name": "Example ADE",
            "serverName": "Jamf Pro",
            "serverUuid": "6A1C0E5B-9D2F-4E7A-8B3C-1D0E9F8A7B6C",
            "tokenExpirationDate": "2027-10-30",
        }
    ]
    b.jamf_ade = {"1": [jamf_ade_device("C02JAMF00008"), jamf_ade_device("C02NOPS00012", prestage="-1")]}
    b.jamf_computers = [jamf_computer("C02JAMF00008")]
    b.iru_tokens = [
        {
            "id": "1411be7d-5e91-439f-8d93-2f5667c60d42",
            "server_name": "Iru",
            "server_uuid": "0d7fda7f-19a7-4ddf-992b-89dbcd2d9dab",
            "access_token_expiry": "2027-03-11T04:41:43Z",
            "status": "SUCCESS",
            "status_reason": None,
        }
    ]
    b.iru_ade = [
        iru_ade_device("DMPIRU000013", family="iPad", blueprint=None, routing=True),
        iru_ade_device("C02IRU000014"),
    ]
    b.iru_devices = [iru_device("DMPIRU000013", platform="iPad"), iru_device("C02IRU000014")]
    return b


def demo_key():
    """A throwaway P-256 key pair for --demo."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, key.public_key()
