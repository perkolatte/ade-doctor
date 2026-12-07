"""Small JSON-over-HTTPS helper shared by the Apple Business and MDM clients.

Standard library only. The HTTP call is a swappable `transport` so tests run
against in-process fakes without a network.
"""

from __future__ import annotations

import email.utils
import http.client
import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass
class Response:
    status: int
    headers: dict[str, str]  # lower-cased names
    body: bytes

    def json(self):
        return json.loads(self.body or b"null")


# (method, url, headers, body) -> Response
Transport = Callable[[str, str, dict[str, str], bytes | None], Response]


class ApiError(Exception):
    """An API call failed in a way retrying won't fix."""


class Unauthorized(ApiError):
    """401: the credential is wrong, expired or revoked."""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: urllib would resend the Authorization header to wherever
    the redirect points. Neither API redirects, so a 3xx is returned as an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirects)


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> Response:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with _opener.open(req, timeout=30) as resp:
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read())
    except urllib.error.HTTPError as e:
        return Response(e.code, {k.lower(): v for k, v in e.headers.items()}, e.read())


RETRYABLE = {429, 500, 502, 503, 504}
MAX_WAIT = 60.0


def request(
    transport: Transport,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None = None,
    attempts: int = 5,
    sleep: Callable[[float], None] = time.sleep,
) -> Response:
    """Send with retries on 429/5xx (honoring Retry-After) and network errors.
    Returns the final response; raising on error statuses is the caller's job."""
    for attempt in range(attempts):
        last = attempt == attempts - 1
        try:
            resp = transport(method, url, headers, body)
        except (OSError, http.client.HTTPException) as e:
            if last:
                raise ApiError(f"Could not reach {url}: {e}") from e
            sleep(2**attempt)
            continue
        if resp.status not in RETRYABLE or last:
            return resp
        delay = _retry_after(resp, 2**attempt)
        if delay > MAX_WAIT:
            return resp  # the server wants a longer pause than we'll wait; let the caller report it
        sleep(delay)
    raise AssertionError("unreachable")


def _retry_after(resp: Response, default: float, now: datetime | None = None) -> float:
    """Seconds to wait. Retry-After is either a number of seconds or an HTTP date (RFC 9110)."""
    value = resp.headers.get("retry-after", "").strip()
    if not value:
        return default
    try:
        delay = float(value)
        if not math.isfinite(delay):
            return default
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return default
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        delay = (when - (now or datetime.now(timezone.utc))).total_seconds()
    return max(delay, 0.0)


def error_message(resp: Response) -> str:
    """A one-line summary of an error body, whatever its shape."""
    try:
        data = resp.json()
    except ValueError:
        return resp.body[:200].decode(errors="replace")
    if isinstance(data, dict):
        # Apple: {"errors": [{"title", "detail"}]}; Fleet: {"message", "errors": [{"reason"}]};
        # OAuth: {"error", "error_description"}
        errs = data.get("errors")
        if isinstance(errs, list) and errs and isinstance(errs[0], dict):
            e = errs[0]
            return e.get("detail") or e.get("reason") or e.get("title") or json.dumps(e)
        for key in ("error_description", "message", "error"):
            if data.get(key):
                return str(data[key])
    return json.dumps(data)[:200]
