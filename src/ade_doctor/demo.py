"""An in-process fake of the Apple Business API and Fleet, for --demo and the tests.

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
CLIENT_ID = "BUSINESSAPI.00000000-0000-0000-0000-000000000000"
KEY_ID = "demo-key"
FLEET_SERVICE = "1F97349736CF4614A94F624E705841AD"
JAMF_SERVICE = "6A1C0E5B9D2F4E7A8B3C1D0E9F8A7B6C"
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
    expire_after: int | None = None  # reject the access token after this many API calls (once)
    requests: list[str] = field(default_factory=list)
    _issued: int = 0
    _calls_since_token: int = 0

    def __call__(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
        self.requests.append(f"{method} {url}")
        if url == TOKEN_URL:
            return self._token(body or b"")
        if url.startswith(ABM_URL):
            return self._abm(url, headers)
        if url.startswith(FLEET_URL):
            return self._fleet(url, headers)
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

    def _abm(self, url: str, headers: dict[str, str]) -> Response:
        if not headers.get("Authorization", "").startswith("Bearer abm-"):
            return _json(401, {"errors": [{"status": "401", "title": "Unauthorized"}]})
        self._calls_since_token += 1
        if self.expire_after is not None and self._calls_since_token > self.expire_after:
            self.expire_after = None
            return _json(401, {"errors": [{"status": "401", "title": "Token expired"}]})
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        path = parts.path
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
    ]
    b.services = {
        FLEET_SERVICE: (
            "Fleet",
            ["C02FLEET0001", "C02FLEET0002", "DMPMISS00004", "C02PROF00005", "F2LMANU00006", "DY3ATV000007"],
        ),
        JAMF_SERVICE: ("Jamf Pro", ["C02JAMF00008"]),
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
    return b


def demo_key():
    """A throwaway P-256 key pair for --demo."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return pem, key.public_key()
