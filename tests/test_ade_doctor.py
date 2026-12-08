import json
from datetime import timedelta

import pytest

from ade_doctor import abm as abm_mod
from ade_doctor import cli, demo, fleet
from ade_doctor.abm import AbmClient, client_assertion
from ade_doctor.checks import diagnose
from ade_doctor.fleet import FleetClient
from ade_doctor.http import ApiError, Response, Unauthorized, request


@pytest.fixture
def keys():
    return demo.demo_key()


def make(backend, pem):
    abm = AbmClient(
        demo.CLIENT_ID,
        demo.KEY_ID,
        pem,
        api_url=demo.ABM_URL,
        token_url=demo.TOKEN_URL,
        transport=backend,
        sleep=lambda s: None,
    )
    return abm, FleetClient(demo.FLEET_URL, "fleet-demo-token", transport=backend, sleep=lambda s: None)


def run(backend, pem, **kw):
    abm, fl = make(backend, pem)
    return diagnose(abm.snapshot(), [fl.view()], backend.now, **kw)


def codes(report):
    return {(f.code, f.subject) for f in report.findings}


# Apple Business client --------------------------------------------------------


def test_assertion_is_verified_by_the_fake(keys):
    pem, public = keys
    backend = demo.scenario(public_key=public)
    abm, _ = make(backend, pem)
    assert len(abm.devices()) == 13
    other_pem, _ = demo.demo_key()
    abm_wrong_key, _ = make(demo.scenario(public_key=public), other_pem)
    with pytest.raises(Unauthorized, match="bad signature"):
        abm_wrong_key.devices()


def test_assertion_claims(keys):
    pem, _ = keys
    jwt = client_assertion("BUSINESSAPI.x", "kid1", pem, now=1_000)
    header, claims, sig = jwt.split(".")
    claims = json.loads(demo._b64d(claims))
    assert json.loads(demo._b64d(header)) == {"alg": "ES256", "kid": "kid1"}
    assert claims["iss"] == claims["sub"] == "BUSINESSAPI.x"
    assert claims["aud"] == abm_mod.ASSERTION_AUDIENCE
    assert claims["exp"] - claims["iat"] == 600
    assert len(demo._b64d(sig)) == 64  # raw r||s, not DER


def test_rejects_non_p256_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP384R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with pytest.raises(ApiError, match="P-256"):
        client_assertion("c", "k", pem)


def test_pagination_follows_links_next(keys):
    pem, public = keys
    backend = demo.scenario(public_key=public)
    abm, _ = make(backend, pem)
    snap = abm.snapshot()
    assert len(snap.devices) == 13  # 5 pages of 3
    assert sum("/v1/orgDevices" in r for r in backend.requests) == 5
    fleet_service = next(s for s in snap.servers if s.name == "Fleet")
    assert len(fleet_service.device_ids) == 6  # 2 pages


def test_expired_access_token_is_replaced_once(keys):
    pem, public = keys
    backend = demo.scenario(public_key=public)
    backend.expire_after = 2
    abm, _ = make(backend, pem)
    assert len(abm.devices()) == 13
    assert sum(r.startswith("POST") for r in backend.requests) == 2


def test_retries_429_with_retry_after():
    calls, waits = [], []

    def transport(method, url, headers, body):
        calls.append(url)
        if len(calls) < 3:
            return Response(429, {"retry-after": "7"}, b"")
        return Response(200, {}, b"{}")

    resp = request(transport, "GET", "https://x", {}, sleep=waits.append)
    assert resp.status == 200 and waits == [7.0, 7.0]


def test_network_errors_retry_then_raise():
    def transport(*a):
        raise OSError("connection reset")

    with pytest.raises(ApiError, match="Could not reach"):
        request(transport, "GET", "https://x", {}, attempts=3, sleep=lambda s: None)


# Checks -----------------------------------------------------------------------


def test_demo_scenario_findings(keys):
    pem, public = keys
    report = run(demo.scenario(public_key=public), pem)
    assert codes(report) == {
        ("unassigned", "C02NOSVC0003"),
        ("missing_in_mdm", "DMPMISS00004"),
        ("profile_error", "C02PROF00005"),
        ("manual_enrollment", "F2LMANU00006"),
        ("unsupported_family", "DY3ATV000007"),
        ("stale_pending", "C02OLD000011"),
        ("token_expiring", "Fleet token"),
    }
    # Watch (not ADE) and the released Mac are ignored; only Fleet is connected here.
    assert report.devices_checked == 11
    assert report.unchecked_services == {"Jamf Pro", "Iru"}
    assert report.by_service == {"Fleet": 6, "Jamf Pro": 2, "Iru": 2}
    assert report.unassigned == 1
    assert report.findings[0].severity == "error"
    assert report.worst() == "error"


def test_healthy_org_has_no_findings(keys):
    pem, public = keys
    b = demo.FakeBackend(public_key=public)
    b.devices = [demo.device("C02OK0000001", "Mac", "Mac mini")]
    b.services = {demo.FLEET_SERVICE: ("Fleet", ["C02OK0000001"])}
    b.fleet_tokens = [{"id": 1, "mdm_server_uuid": demo.FLEET_SERVICE.lower(), "renew_date": "2027-11-01T00:00:00Z"}]
    b.fleet_hosts = [demo.fleet_host("C02OK0000001", "On (automatic)")]
    report = run(b, pem)
    assert report.findings == [] and report.worst() is None


def test_token_problems(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens[0].update(renew_date=(b.now - timedelta(days=1)).isoformat(), terms_expired=True, token_invalid=True)
    b.fleet_tokens.append({"id": 2, "org_name": "Other org", "mdm_server_uuid": "ffffffff-0000-0000-0000-000000000000"})
    report = run(b, pem)
    token = [f for f in report.findings if f.subject == "Fleet token"]
    assert sorted(f.code for f in token) == ["token_expired", "token_problem", "token_problem", "token_unmatched"]


def test_pending_host_assigned_elsewhere(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_hosts.append(demo.fleet_host("C02JAMF00008", "Pending"))
    report = run(b, pem)
    msg = next(f.message for f in report.findings if f.subject == "C02JAMF00008")
    assert "assigns it to Jamf Pro" in msg


def test_unenrolled_host(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_hosts[0]["mdm"]["enrollment_status"] = "Off"
    assert ("unenrolled", "C02FLEET0001") in codes(run(b, pem))


def test_fleet_service_override(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens[0]["mdm_server_uuid"] = None  # token doesn't say which service it is
    report = run(b, pem)
    assert report.unchecked_services == {"Fleet", "Jamf Pro", "Iru"}
    report = run(b, pem, extra_service_ids={"Fleet": {demo.FLEET_SERVICE}})
    assert report.unchecked_services == {"Jamf Pro", "Iru"}
    assert ("profile_error", "C02PROF00005") in codes(report)


# Fleet adapter ----------------------------------------------------------------


def test_fleet_older_abm_tokens_path(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_tokens_path = "abm_tokens"
    _, fl = make(b, pem)
    assert len(fl.tokens()) == 1


def test_fleet_needs_premium(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.fleet_premium = False
    _, fl = make(b, pem)
    with pytest.raises(ApiError, match="Premium"):
        fl.tokens()


def test_fleet_bad_token(keys):
    _, fl = make(demo.scenario(), keys[0])
    fl.headers["Authorization"] = "Bearer wrong"
    with pytest.raises(Unauthorized):
        fl.hosts()


def test_fleet_host_pagination(keys, monkeypatch):
    monkeypatch.setattr(fleet, "PER_PAGE", 2)
    b = demo.scenario()
    _, fl = make(b, keys[0])
    hosts = fl.hosts()
    assert set(hosts) == {"C02FLEET0001", "C02FLEET0002", "C02PROF00005", "F2LMANU00006", "C02OLD000011"}
    assert hosts["F2LMANU00006"].group == "📱 iPhones"
    assert sum("/hosts?" in r for r in b.requests) == 4  # 6 hosts: 2+2+2, then an empty page


# CLI --------------------------------------------------------------------------


def test_cli_demo_exit_codes(capsys):
    assert cli.main(["--demo"]) == cli.EXIT_PROBLEMS
    out = capsys.readouterr().out
    assert "5 errors, 3 warnings." in out
    assert cli.main(["--demo", "--fail-on", "error"]) == cli.EXIT_PROBLEMS


def test_cli_fail_on_error_ignores_warnings(monkeypatch, capsys):
    real = demo.scenario

    def only_warnings(public_key=None):
        b = real(public_key)
        b.devices = [d for d in b.devices if d["id"] in {"C02FLEET0001", "F2LMANU00006"}]
        return b

    monkeypatch.setattr(demo, "scenario", only_warnings)
    assert cli.main(["--demo", "--fail-on", "error"]) == cli.EXIT_OK
    assert cli.main(["--demo"]) == cli.EXIT_PROBLEMS


def test_cli_json(capsys):
    cli.main(["--demo", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["devices_checked"] == 11 and data["unassigned"] == 1
    assert {f["code"] for f in data["findings"]} >= {"unassigned", "profile_error"}


def test_cli_missing_credentials(monkeypatch, capsys):
    for v in ("ABM_CLIENT_ID", "ABM_KEY_ID", "ABM_KEY_FILE", "FLEET_URL", "FLEET_API_TOKEN", "JAMF_URL", "IRU_API_URL"):
        monkeypatch.delenv(v, raising=False)
    assert cli.main([]) == cli.EXIT_ERROR
    assert "ABM_CLIENT_ID" in capsys.readouterr().err
    assert cli.main(["--fleet-service", "X"]) == cli.EXIT_USAGE


def test_cli_fleet_url_without_token(monkeypatch, tmp_path, keys, capsys):
    key = tmp_path / "k.pem"
    key.write_bytes(keys[0])
    monkeypatch.setenv("ABM_CLIENT_ID", "c")
    monkeypatch.setenv("ABM_KEY_ID", "k")
    monkeypatch.setenv("ABM_KEY_FILE", str(key))
    monkeypatch.setenv("FLEET_URL", "https://fleet.example")
    monkeypatch.delenv("FLEET_API_TOKEN", raising=False)
    assert cli.main([]) == cli.EXIT_ERROR
    assert "FLEET_API_TOKEN" in capsys.readouterr().err


def test_cli_unreadable_key(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("ABM_CLIENT_ID", "c")
    monkeypatch.setenv("ABM_KEY_ID", "k")
    monkeypatch.setenv("ABM_KEY_FILE", str(tmp_path / "missing.pem"))
    monkeypatch.delenv("FLEET_URL", raising=False)
    assert cli.main([]) == cli.EXIT_ERROR
    assert "missing.pem" in capsys.readouterr().err
