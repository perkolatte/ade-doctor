"""A device missing from Fleet's host list is looked up by serial before it's reported."""

import pytest
from test_ade_doctor import codes, run

from ade_doctor import demo
from ade_doctor.mdm import MdmHost, MdmView


@pytest.fixture
def keys():
    return demo.demo_key()


def test_host_missed_by_paging_is_found_by_lookup(keys):
    pem, _ = keys
    b = demo.scenario()
    # A host deleted mid-listing shifts the next page, so this one never appears in the list.
    gone = next(h for h in b.fleet_hosts if h["hardware_serial"] == "C02FLEET0001")
    b.fleet_hosts.remove(gone)
    b.fleet_hidden_hosts.append(gone)
    report = run(b, pem)
    assert not any(f.subject == "C02FLEET0001" for f in report.findings)
    assert b.fleet_lookups >= 1


def test_truly_missing_device_is_still_reported(keys):
    pem, _ = keys
    b = demo.scenario()
    report = run(b, pem)
    assert ("missing_in_mdm", "DMPMISS00004") in codes(report)
    assert b.fleet_lookups == 1  # only the device that wasn't listed


def test_lookup_must_match_the_serial_not_a_hostname(keys):
    pem, _ = keys
    b = demo.scenario()
    b.fleet_hidden_hosts.append(
        {
            "hostname": "DMPMISS00004",
            "hardware_serial": "OTHERSERIAL1",
            "platform": "darwin",
            "mdm": {"enrollment_status": "On (automatic)"},
        }
    )
    assert ("missing_in_mdm", "DMPMISS00004") in codes(run(b, pem))


def test_lookups_are_capped():
    calls = []
    view = MdmView("Fleet", {"Mac"}, [], {}, lookup=lambda s: calls.append(s), lookups_left=2)
    assert [view.find(s) for s in ("A", "B", "C")] == [None, None, None]
    assert calls == ["A", "B"]


def test_found_host_is_cached():
    host = MdmHost("ABC", "automatic")
    calls = []
    view = MdmView("Fleet", {"Mac"}, [], {}, lookup=lambda s: calls.append(s) or host)
    assert view.find("abc") is host and view.find("ABC") is host
    assert calls == ["ABC"]
