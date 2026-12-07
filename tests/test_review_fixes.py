"""Edge cases: malformed responses, credential safety and the check logic's corners."""

import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import pytest
from test_ade_doctor import codes, make, run

from ade_doctor import cli, demo, http
from ade_doctor.checks import diagnose
from ade_doctor.fleet import FleetClient
from ade_doctor.http import ApiError, Response


@pytest.fixture
def keys():
    return demo.demo_key()


def patched(backend, path, body, status=200):
    """Wrap a backend so one path returns a fixed body."""

    def transport(method, url, headers, data):
        if path in url:
            return Response(status, {}, body if isinstance(body, bytes) else json.dumps(body).encode())
        return backend(method, url, headers, data)

    return transport


# Apple Business: shapes, pagination safety ------------------------------------


@pytest.mark.parametrize("body", [{}, {"data": {"id": "x"}}, {"data": [1, 2]}, [], b"not json"])
def test_malformed_apple_page_is_an_error(keys, body):
    pem, public = keys
    abm, _ = make(patched(demo.scenario(public_key=public), "/v1/orgDevices", body), pem)
    with pytest.raises(ApiError):
        abm.devices()


def test_empty_apple_page_is_fine(keys):
    pem, public = keys
    abm, _ = make(patched(demo.scenario(public_key=public), "/v1/orgDevices", {"data": [], "links": {}}), pem)
    assert abm.devices() == []


def test_next_link_on_another_host_stays_on_the_api_host(keys):
    pem, public = keys
    backend = demo.scenario(public_key=public)
    # Apple's docs show next links on api-business.apple; the token must still only go to our host.
    first = {"data": [], "links": {"next": "https://evil.example/v1/orgDevices?cursor=1"}}

    def transport(method, url, headers, data):
        if "/v1/orgDevices" in url and "cursor" not in url:
            return Response(200, {}, json.dumps(first).encode())
        return backend(method, url, headers, data)

    abm, _ = make(transport, pem)
    abm.devices()
    assert not any("evil.example" in r for r in backend.requests)
    assert f"GET {demo.ABM_URL}/v1/orgDevices?cursor=1" in backend.requests


def test_cursor_without_next_link_is_an_error(keys):
    pem, public = keys
    page = {"data": [], "links": {}, "meta": {"paging": {"nextCursor": "abc"}}}
    abm, _ = make(patched(demo.scenario(public_key=public), "/v1/orgDevices", page), pem)
    with pytest.raises(ApiError, match="nextCursor"):
        abm.devices()


def test_repeating_next_link_is_refused(keys):
    pem, public = keys
    page = {"data": [], "links": {"next": f"{demo.ABM_URL}/v1/orgDevices?limit=100"}}
    abm, _ = make(patched(demo.scenario(public_key=public), "/v1/orgDevices", page), pem)
    with pytest.raises(ApiError, match="looped"):
        abm.devices()


@pytest.mark.parametrize("body", [[], {"access_token": 5}, {}, b"oops"])
def test_bad_token_response(keys, body):
    pem, public = keys
    abm, _ = make(patched(demo.scenario(public_key=public), demo.TOKEN_URL, body), pem)
    with pytest.raises(ApiError, match="access_token"):
        abm.devices()


def test_redirects_are_not_followed():
    handler = http._NoRedirects()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None


def test_retry_after_values():
    now = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)
    soon = format_datetime(now + timedelta(seconds=30), usegmt=True)
    assert http._retry_after(Response(503, {"retry-after": soon}, b""), 1, now=now) == 30
    past = Response(503, {"retry-after": "Wed, 21 Oct 2015 07:28:00 GMT"}, b"")
    assert http._retry_after(past, 1, now=now) == 0
    for bad in ("soon", "NaN", "inf"):
        assert http._retry_after(Response(503, {"retry-after": bad}, b""), 4) == 4


def test_long_retry_after_is_not_cut_short():
    waits = []
    resp = http.request(
        lambda *a: Response(429, {"retry-after": "600"}, b""), "GET", "https://x", {}, sleep=waits.append
    )
    assert resp.status == 429 and waits == []


# Fleet: shapes and safety -----------------------------------------------------


def test_fleet_requires_https():
    with pytest.raises(ApiError, match="https"):
        FleetClient("http://fleet.example", "t")


@pytest.mark.parametrize("body", [{}, {"hosts": None}, {"hosts": [1]}, None])
def test_malformed_fleet_hosts_is_an_error(keys, body):
    pem, public = keys
    _, fl = make(patched(demo.scenario(public_key=public), "/api/v1/fleet/hosts", body), pem)
    with pytest.raises(ApiError, match="unexpected response"):
        fl.hosts()


def test_null_tokens_body_does_not_fall_back(keys):
    pem, public = keys
    backend = demo.scenario(public_key=public)
    _, fl = make(patched(backend, "/ab_tokens", None), pem)
    with pytest.raises(ApiError, match="unexpected response"):
        fl.tokens()
    assert not any("abm_tokens" in r for r in backend.requests)


def test_renew_date_without_offset_is_utc(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens[0]["renew_date"] = "2026-12-10T00:00:00"
    _, fl = make(b, pem)
    assert fl.tokens()[0].renew_date.tzinfo is not None
    b.fleet_tokens[0]["renew_date"] = "next tuesday"
    with pytest.raises(ApiError, match="renew_date"):
        fl.tokens()


# Check logic ------------------------------------------------------------------


def test_warn_days_uses_exact_time(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens[0]["renew_date"] = (b.now + timedelta(days=30, hours=12)).isoformat()
    assert not any(f.code == "token_expiring" for f in run(b, pem, warn_days=30).findings)
    b.fleet_tokens[0]["renew_date"] = (b.now + timedelta(days=29, hours=23)).isoformat()
    assert any(f.code == "token_expiring" for f in run(b, pem, warn_days=30).findings)


def test_personal_enrollment(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_hosts[0]["mdm"]["enrollment_status"] = "On (personal)"
    assert ("personal_enrollment", "C02FLEET0001") in codes(run(b, pem))


def test_assigned_status_without_service(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.services[demo.FLEET_SERVICE][1].remove("C02FLEET0001")  # unassigned between the two reads
    report = run(b, pem)
    assert ("assignment_unknown", "C02FLEET0001") in codes(report)
    assert ("unassigned", "C02FLEET0001") not in codes(report)


def test_stale_pending_skipped_when_fleet_serves_several_orgs(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens.append({"id": 2, "org_name": "Org B", "mdm_server_uuid": "ffffffff-0000-0000-0000-000000000000"})
    assert ("stale_pending", "C02OLD000011") not in codes(run(b, pem))


def test_pending_on_unmapped_service_isnt_called_another_mdm(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_hosts.append(demo.fleet_host("C02JAMF00008", "Pending"))
    abm, fl = make(b, pem)
    view = fl.view()
    view.tokens[0].server_id = None  # Fleet's own service can't be identified
    report = diagnose(abm.snapshot(), [view], b.now)
    msg = next(f.message for f in report.findings if f.subject == "C02JAMF00008")
    assert "if that isn't Fleet's service" in msg and "--fleet-service" in msg


def test_override_silences_unmatched_token_advice(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens[0]["mdm_server_uuid"] = "ffffffff-0000-0000-0000-000000000000"
    unmatched = next(f for f in run(b, pem).findings if f.code == "token_unmatched")
    assert f"Fleet = {demo.FLEET_SERVICE}" in unmatched.message and "Jamf Pro = " in unmatched.message
    report = run(b, pem, extra_service_ids={"Fleet": {demo.FLEET_SERVICE}})
    assert not any(f.code == "token_unmatched" for f in report.findings)
    assert ("profile_error", "C02PROF00005") in codes(report)


# CLI --------------------------------------------------------------------------


def test_cli_rejects_unknown_fleet_service(capsys):
    assert cli.main(["--demo", "--fleet-service", "NOT-A-SERVICE"]) == cli.EXIT_USAGE
    assert "NOT-A-SERVICE" in capsys.readouterr().err
    dashed = "1f973497-36cf-4614-a94f-624e705841ad"
    assert cli.main(["--demo", "--fleet-service", dashed]) == cli.EXIT_PROBLEMS


def test_cli_json_is_ascii(capsys, monkeypatch):
    real = demo.scenario

    def accented(public_key=None):
        b = real(public_key)
        b.services[demo.JAMF_SERVICE] = ("Équipe Jamf", b.services[demo.JAMF_SERVICE][1])
        return b

    monkeypatch.setattr(demo, "scenario", accented)
    cli.main(["--demo", "--json"])
    out = capsys.readouterr().out
    assert out.isascii() and "Équipe Jamf" in json.loads(out)["unchecked_services"]


@pytest.mark.parametrize("attributes", [None, {}, {"serialNumber": "X"}])
def test_device_without_attributes_is_an_error(keys, attributes):
    pem, public = keys
    body = {"data": [{"type": "orgDevices", "id": "D1", "attributes": attributes}], "links": {}}
    abm, _ = make(patched(demo.scenario(public_key=public), "/v1/orgDevices", body), pem)
    with pytest.raises(ApiError, match="D1"):
        abm.devices()


def test_ipod_is_checked(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.devices.append(demo.device("IPODNOSVC012", "iPod", "iPod touch", status="UNASSIGNED"))
    assert ("unassigned", "IPODNOSVC012") in codes(run(b, pem))


def test_fleet_stream_error_is_an_error(keys):
    pem, public = keys
    body = {"hosts": [demo.fleet_host("C02FLEET0001", "On (automatic)")], "error": "context canceled"}
    _, fl = make(patched(demo.scenario(public_key=public), "/api/v1/fleet/hosts", body), pem)
    with pytest.raises(ApiError, match="partway"):
        fl.hosts()


def test_device_listed_by_two_services(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.services[demo.JAMF_SERVICE][1].append("DMPMISS00004")  # moving from Fleet to Jamf
    report = run(b, pem)
    assert ("assignment_unknown", "DMPMISS00004") in codes(report)
    assert ("missing_in_mdm", "DMPMISS00004") not in codes(report)
    assert report.unassigned == 1


def test_assignment_unknown_is_not_counted_unassigned(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.services[demo.FLEET_SERVICE][1].remove("C02FLEET0001")
    assert run(b, pem).unassigned == 1  # only C02NOSVC0003


@pytest.mark.parametrize("value", ["-1", "3651", "1000000000"])
def test_warn_days_range(value, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["--demo", "--warn-days", value])
    assert e.value.code == 2
