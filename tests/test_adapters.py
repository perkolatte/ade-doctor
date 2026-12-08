import json
from datetime import datetime, timezone

import pytest

from ade_doctor import cli, demo, fix, iru, jamf
from ade_doctor.abm import AbmClient
from ade_doctor.checks import diagnose
from ade_doctor.http import ApiError, Unauthorized
from ade_doctor.iru import IruClient
from ade_doctor.jamf import JamfClient


def nosleep(_):
    return None


def abm_for(b, pem):
    return AbmClient(
        demo.CLIENT_ID,
        demo.KEY_ID,
        pem,
        api_url=demo.ABM_URL,
        token_url=demo.TOKEN_URL,
        transport=b,
        sleep=nosleep,
    )


def jamf_for(b, secret=demo.JAMF_SECRET):
    return JamfClient(demo.JAMF_URL, demo.JAMF_CLIENT_ID, secret, transport=b, sleep=nosleep)


def iru_for(b, token=demo.IRU_TOKEN):
    return IruClient(demo.IRU_URL, token, transport=b, sleep=nosleep)


def report_for(b, pem, *views, **kw):
    return diagnose(abm_for(b, pem).snapshot(), [v.view() for v in views], b.now, **kw)


def codes(report):
    return {(f.code, f.subject) for f in report.findings}


@pytest.fixture
def keys():
    return demo.demo_key()


# Jamf Pro ---------------------------------------------------------------------


def test_jamf_token_and_prestage(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    report = report_for(b, pem, jamf_for(b))
    assert "Jamf Pro" not in report.unchecked_services
    jamf_findings = {c for c in codes(report) if c[1] in {"C02JAMF00008", "C02NOPS00012", "Jamf Pro token"}}
    assert jamf_findings == {("no_enrollment_profile", "C02NOPS00012")}
    f = next(f for f in report.findings if f.subject == "C02NOPS00012")
    assert f.severity == "error" and "PreStage" in f.message


def test_jamf_token_expiry_is_a_date(keys):
    b = demo.scenario()
    b.jamf_instances[0]["tokenExpirationDate"] = "2026-12-20"
    (token,) = jamf_for(b).tokens()
    assert token.renew_date == datetime(2026, 12, 20, tzinfo=timezone.utc)
    assert token.server_id == demo.JAMF_SERVICE


def test_jamf_enrolled_without_prestage_is_a_warning(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.jamf_computers.append(demo.jamf_computer("C02NOPS00012", ade=False))
    report = report_for(b, pem, jamf_for(b))
    got = {(f.code, f.severity) for f in report.findings if f.subject == "C02NOPS00012"}
    assert got == {("no_enrollment_profile", "warning"), ("manual_enrollment", "warning")}


def test_jamf_sync_failure_is_profile_error(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.jamf_computers = []
    b.jamf_ade["1"][0] = demo.jamf_ade_device("C02JAMF00008", sync="ASSIGN_FAILED", failures=3)
    assert ("profile_error", "C02JAMF00008") in codes(report_for(b, pem, jamf_for(b)))


def test_jamf_computer_and_mobile_enrollment():
    b = demo.scenario()
    b.jamf_computers += [
        demo.jamf_computer("C02MAN000001", ade=False),
        demo.jamf_computer("C02OFF000001", managed=False),
    ]
    b.jamf_mobiles = [
        demo.jamf_mobile("F2LADE000001"),
        demo.jamf_mobile("F2LBYOD00001", prestage=None, ownership="UserEnrollment", enrollment_type="user"),
        demo.jamf_mobile("F2LMAN000001", prestage=None, enrollment_type="device"),
        demo.jamf_mobile("F2LCFG000001", prestage=None, enrollment_type="supervised"),
        demo.jamf_mobile("F2LOFF000001", managed=False),
    ]
    hosts = jamf_for(b).hosts()
    assert {s: h.enrollment for s, h in hosts.items()} == {
        "C02JAMF00008": "automatic",
        "C02NOPS00012": "pending",
        "C02MAN000001": "manual",
        "C02OFF000001": "off",
        "F2LADE000001": "automatic",
        "F2LBYOD00001": "personal",
        "F2LMAN000001": "manual",
        "F2LCFG000001": None,  # supervised without a PreStage: maybe Apple Configurator, so unknown
        "F2LOFF000001": "off",
    }
    assert hosts["C02NOPS00012"].profile_missing and not hosts["C02JAMF00008"].profile_missing


def test_jamf_pages_until_total_count(monkeypatch):
    monkeypatch.setattr(jamf, "PAGE_SIZE", 2)
    b = demo.scenario()
    b.jamf_computers = [demo.jamf_computer(f"C02PAGE0000{i}") for i in range(5)]
    hosts = jamf_for(b).hosts()
    assert all(f"C02PAGE0000{i}" in hosts for i in range(5))
    assert sum("computers-inventory" in r for r in b.requests) == 3  # 2+2+1, stops at totalCount


def test_jamf_lookup_by_serial():
    b = demo.scenario()
    c = jamf_for(b)
    assert c.host("c02jamf00008").enrollment == "automatic"
    assert c.host("C02NOPE00000") is None
    assert any("filter=hardware.serialNumber" in r for r in b.requests)


def test_jamf_lookup_finds_mobile_devices():
    b = demo.scenario()
    b.jamf_mobiles = [demo.jamf_mobile("F2LADE000001")]
    assert jamf_for(b).host("F2LADE000001").enrollment == "automatic"
    assert any("filter=serialNumber" in r for r in b.requests)


def test_jamf_bad_secret():
    with pytest.raises(Unauthorized, match="API client"):
        jamf_for(demo.scenario(), secret="wrong").tokens()


def test_jamf_access_token_refreshed_once():
    b = demo.scenario()
    c = jamf_for(b)
    c.tokens()
    c._token = "stale"
    c._instances = None
    assert len(c.tokens()) == 1
    assert sum(r.startswith("POST") for r in b.requests) == 2


def test_jamf_needs_https():
    with pytest.raises(ApiError, match="https"):
        JamfClient("http://jamf.example", "c", "s")


# Iru --------------------------------------------------------------------------


def test_iru_healthy_in_demo(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    report = report_for(b, pem, iru_for(b))
    assert "Iru" not in report.unchecked_services
    assert not [f for f in report.findings if f.subject in {"DMPIRU000013", "C02IRU000014", "Iru token"}]


def test_iru_token_problem_and_expiry(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.iru_tokens[0].update(status="BROKEN", status_reason="FORBIDDEN", access_token_expiry="2026-12-01T00:00:00Z")
    report = report_for(b, pem, iru_for(b))
    token = sorted(f.code for f in report.findings if f.subject == "Iru token")
    assert token == ["token_expired", "token_problem"]
    assert "BROKEN (FORBIDDEN)" in next(f.message for f in report.findings if f.code == "token_problem")


def test_iru_device_states(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.iru_ade = [
        demo.iru_ade_device("DMPIRU000013", family="iPad", enrolled=False, blueprint=None),
        demo.iru_ade_device("C02IRU000014", last="FAILED"),
    ]
    b.iru_devices = [demo.iru_device("C02MANUAL001")]
    b.devices.append(demo.device("C02MANUAL001", "Mac", "Mac mini"))
    b.services[demo.IRU_SERVICE][1].append("C02MANUAL001")
    report = report_for(b, pem, iru_for(b))
    assert {c for c in codes(report) if c[1] in {"DMPIRU000013", "C02IRU000014", "C02MANUAL001"}} == {
        ("no_enrollment_profile", "DMPIRU000013"),
        ("profile_error", "C02IRU000014"),
        ("manual_enrollment", "C02MANUAL001"),
    }
    msg = next(f.message for f in report.findings if f.subject == "DMPIRU000013")
    assert "Blueprint" in msg


def test_iru_unenrolled_since_ade_list_is_off():
    b = demo.scenario()
    b.iru_devices[1]["mdm_enabled"] = False  # C02IRU000014 lost MDM after the ADE list was read
    host = iru_for(b).hosts()["C02IRU000014"]
    assert host.enrollment == "off" and not host.profile_missing


def test_iru_follows_next_on_own_host():
    b = demo.scenario()
    b.iru_ade = [demo.iru_ade_device(f"C02IRUPG000{i}") for i in range(7)]
    hosts = iru_for(b).hosts()
    assert all(f"C02IRUPG000{i}" in hosts for i in range(7))
    assert sum("/ade/devices" in r for r in b.requests) == 3  # pages of 3


def test_iru_next_link_cannot_leave_host():
    calls = []

    def transport(method, url, headers, body):
        calls.append(url)
        from ade_doctor.http import Response

        if len(calls) == 1:
            page = {"count": 2, "next": "https://evil.example/api/v1/integrations/apple/ade?offset=1", "results": []}
        else:
            page = {"count": 2, "next": None, "results": []}
        return Response(200, {}, json.dumps(page).encode())

    IruClient(demo.IRU_URL, "t", transport=transport).tokens()
    assert calls[1].startswith(demo.IRU_URL)


def test_iru_lookup_needs_exact_serial():
    b = demo.scenario()
    b.iru_devices.append(demo.iru_device("C02IRU0000145"))  # partial-match trap
    c = iru_for(b)
    assert c.host("C02IRU000014").serial == "C02IRU000014"
    assert c.host("C02IRU") is None


def test_iru_bad_token():
    with pytest.raises(Unauthorized):
        iru_for(demo.scenario(), token="wrong").tokens()


def test_iru_device_list_pages(monkeypatch):
    monkeypatch.setattr(iru, "DEVICE_PAGE", 2)
    b = demo.scenario()
    b.iru_devices = [demo.iru_device(f"C02IRUDEV00{i}") for i in range(5)]
    hosts = iru_for(b).hosts()
    assert all(f"C02IRUDEV00{i}" in hosts for i in range(5))


def test_unsupported_family_for_iru(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.devices.append(demo.device("VISION000001", "Vision", "Apple Vision Pro"))
    b.services[demo.IRU_SERVICE][1].append("VISION000001")
    assert ("unsupported_family", "VISION000001") in codes(report_for(b, pem, iru_for(b)))


# --fix ------------------------------------------------------------------------


def write_rules(tmp_path, rules):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": rules}))
    return path


def test_fix_plan_first_match_wins(keys, tmp_path):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.devices.append(demo.device("DMPNEW000001", "iPad", "iPad mini", status="UNASSIGNED", order="ORD-2000"))
    snap = abm_for(b, pem).snapshot()
    rules = fix.load_rules(
        write_rules(
            tmp_path,
            [
                {"service": "Iru", "models": ["ipad"]},
                {"service": demo.JAMF_SERVICE.lower(), "families": "Mac"},
                {"service": "Fleet", "families": ["iPad"]},
            ],
        ),
        snap.servers,
    )
    p = fix.plan(snap, rules)
    assert {sid: [d.serial for d in ds] for sid, ds in p.assignments.items()} == {
        demo.IRU_SERVICE: ["DMPNEW000001"],
        demo.JAMF_SERVICE: ["C02NOSVC0003"],
    }
    # The Watch, the released Mac and assigned devices are never planned.
    assert p.unmatched == []


def test_fix_unmatched_listed(keys, tmp_path):
    pem, public = keys
    b = demo.scenario(public_key=public)
    snap = abm_for(b, pem).snapshot()
    p = fix.plan(snap, fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "serials": ["X"]}]), snap.servers))
    assert not p.assignments and [d.serial for d in p.unmatched] == ["C02NOSVC0003"]
    assert "No rule matches 1 unassigned device" in fix.describe(p)


@pytest.mark.parametrize(
    "rules, error",
    [
        ([{"service": "Fleet"}], "no conditions"),
        ([{"service": "Nope", "families": ["Mac"]}], "no service is named"),
        ([{"families": ["Mac"]}], "needs a"),
        ([{"service": "Fleet", "family": ["Mac"]}], "unknown keys: family"),
        ([{"service": "Fleet", "serials": [1]}], "list of strings"),
        ([{"service": "Fleet", "families": ["Mac"], "serials": []}], "serials is empty"),
        ([], "non-empty"),
    ],
)
def test_fix_rule_errors(keys, tmp_path, rules, error):
    pem, public = keys
    snap = abm_for(demo.scenario(public_key=public), pem).snapshot()
    with pytest.raises(fix.RuleError, match=error):
        fix.load_rules(write_rules(tmp_path, rules), snap.servers)


def test_fix_duplicate_service_names_need_an_id(keys, tmp_path):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.services["FFFF0000FFFF0000FFFF0000FFFF0000"] = ("Fleet", [])
    snap = abm_for(b, pem).snapshot()
    with pytest.raises(fix.RuleError, match="more than one"):
        fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "families": ["Mac"]}]), snap.servers)


def test_fix_apply_assigns_and_waits(keys, tmp_path):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.activity_polls = 2
    abm = abm_for(b, pem)
    snap = abm.snapshot()
    rules = fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "order_numbers": ["ORD-1002"]}]), snap.servers)
    ((server, act),) = fix.apply(abm, fix.plan(snap, rules), sleep=nosleep)
    assert server.name == "Fleet" and act.succeeded and act.log_url
    assert "C02NOSVC0003" in b.services[demo.FLEET_SERVICE][1]
    # A second run finds nothing left to do.
    snap = abm_for(b, pem).snapshot()
    assert not fix.plan(snap, rules).assignments


def test_fix_apply_batches(keys, tmp_path, monkeypatch):
    monkeypatch.setattr(fix, "BATCH", 2)
    pem, public = keys
    b = demo.scenario(public_key=public)
    for i in range(5):
        b.devices.append(demo.device(f"C02BATCH000{i}", "Mac", "Mac mini", status="UNASSIGNED"))
    abm = abm_for(b, pem)
    snap = abm.snapshot()
    rules = fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "families": ["Mac"]}]), snap.servers)
    results = fix.apply(abm, fix.plan(snap, rules), sleep=nosleep)
    assert len(results) == 3 and all(a.succeeded for _, a in results)  # 6 Macs in batches of 2


def test_fix_apply_stops_waiting_at_deadline(keys, tmp_path):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.activity_polls = 1000
    abm = abm_for(b, pem)
    snap = abm.snapshot()
    rules = fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "families": ["Mac"]}]), snap.servers)
    now = [0.0]

    def sleep(s):
        now[0] += s

    ((_, act),) = fix.apply(abm, fix.plan(snap, rules), wait=30, sleep=sleep, clock=lambda: now[0])
    assert not act.finished and now[0] >= 30


def test_cli_fix_dry_run_and_apply(tmp_path, capsys):
    rules = write_rules(tmp_path, [{"service": "Jamf Pro", "families": ["Mac"]}])
    assert cli.main(["--demo", "--fix", str(rules)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "Assign 1 device to Jamf Pro" in out and "Dry run" in out
    assert cli.main(["--demo", "--fix", str(rules), "--apply"]) == cli.EXIT_OK
    assert "COMPLETED_WITH_SUCCESS" in capsys.readouterr().out


def test_fix_reports_accepted_activity_before_a_later_failure(keys, tmp_path, monkeypatch):
    monkeypatch.setattr(fix, "BATCH", 1)
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.devices.append(demo.device("C02SECOND001", "Mac", "Mac mini", status="UNASSIGNED"))
    abm = abm_for(b, pem)
    snap = abm.snapshot()
    rules = fix.load_rules(write_rules(tmp_path, [{"service": "Fleet", "families": ["Mac"]}]), snap.servers)
    real, calls, seen = abm.assign, [], []

    def assign(sid, ids):
        calls.append(ids)
        if len(calls) == 2:
            raise ApiError("boom")
        return real(sid, ids)

    abm.assign = assign
    with pytest.raises(ApiError):
        fix.apply(abm, fix.plan(snap, rules), sleep=nosleep, on_started=lambda s, a, n: seen.append(a.id))
    assert seen == ["act-1"]


def test_cli_apply_needs_fix(capsys):
    assert cli.main(["--demo", "--apply"]) == cli.EXIT_USAGE


def test_cli_bad_rules_exit_usage(tmp_path, capsys):
    rules = write_rules(tmp_path, [{"service": "Fleet"}])
    assert cli.main(["--demo", "--fix", str(rules)]) == cli.EXIT_USAGE
    assert "no conditions" in capsys.readouterr().err


# CLI wiring --------------------------------------------------------------------


def test_cli_jamf_needs_secret(monkeypatch, tmp_path, keys, capsys):
    key = tmp_path / "k.pem"
    key.write_bytes(keys[0])
    for v in ("FLEET_URL", "IRU_API_URL", "JAMF_CLIENT_SECRET"):
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setenv("ABM_CLIENT_ID", "c")
    monkeypatch.setenv("ABM_KEY_ID", "k")
    monkeypatch.setenv("ABM_KEY_FILE", str(key))
    monkeypatch.setenv("JAMF_URL", "https://jamf.example")
    monkeypatch.setenv("JAMF_CLIENT_ID", "id")
    assert cli.main([]) == cli.EXIT_ERROR
    assert "JAMF_CLIENT_SECRET" in capsys.readouterr().err


def test_cli_service_flag_needs_url(monkeypatch, capsys):
    monkeypatch.delenv("IRU_API_URL", raising=False)
    assert cli.main(["--iru-service", "X"]) == cli.EXIT_USAGE
    assert "IRU_API_URL" in capsys.readouterr().err


def test_token_unmatched_names_the_right_flag(keys):
    pem, public = keys
    b = demo.scenario(public_key=public)
    b.jamf_instances[0]["serverUuid"] = "ffffffff-0000-0000-0000-000000000000"
    report = report_for(b, pem, jamf_for(b))
    msg = next(f.message for f in report.findings if f.code == "token_unmatched")
    assert "--jamf-service" in msg
