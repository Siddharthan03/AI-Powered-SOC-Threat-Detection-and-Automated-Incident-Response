import pytest

from aegissoc.ingest import normalize_wazuh

SAMPLE = {
    "timestamp": "2026-11-25T12:04:05.123+0000",
    "rule": {
        "level": 5,
        "description": "sshd: Attempt to login using a non-existent user",
        "id": "5710",
        "mitre": {
            "id": ["T1110.001", "T1021.004"],
            "tactic": ["Credential Access"],
            "technique": ["Password Guessing"],
        },
        "groups": ["syslog", "sshd", "authentication_failed", "invalid_login"],
    },
    "agent": {"id": "000", "name": "sid"},
    "id": "1795608253.11648",
    "full_log": "Nov 25 12:04:05 sid sshd-session[65340]: Invalid user fakeuser",
    "data": {"srcip": "192.168.64.1", "srcuser": "fakeuser"},
}


def test_normalize_maps_core_fields():
    alert = normalize_wazuh(SAMPLE)
    assert alert.id == "1795608253.11648"
    assert alert.rule_id == "5710"
    assert alert.level == 5
    assert alert.host == "sid"
    assert alert.src_ip == "192.168.64.1"
    assert alert.user == "fakeuser"
    assert alert.attack_techniques == ["T1110.001", "T1021.004"]
    assert alert.timestamp.year == 2026


def test_missing_optional_fields_are_fine():
    alert = normalize_wazuh({"id": "1.1", "rule": {"id": "100", "description": "x", "level": 3}})
    assert alert.attack_techniques == []
    assert alert.src_ip is None
    assert alert.host is None


def test_missing_id_is_rejected():
    with pytest.raises(KeyError):
        normalize_wazuh({"rule": {}})