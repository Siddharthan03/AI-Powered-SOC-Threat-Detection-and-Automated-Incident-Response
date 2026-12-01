from aegissoc import storage
from aegissoc.models import Alert


def make_alert(alert_id="a1"):
    return Alert(
        id=alert_id,
        rule_id="5710",
        rule_name="test",
        level=5,
        attack_techniques=["T1110"],
        host="sid",
        src_ip="192.168.64.1",
    )


def test_save_and_get(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "t.db"))
    assert storage.save_alert(make_alert()) is True
    got = storage.get_alert("a1")
    assert got is not None
    assert got.attack_techniques == ["T1110"]


def test_duplicate_is_ignored(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "t.db"))
    storage.save_alert(make_alert())
    assert storage.save_alert(make_alert()) is False
    assert len(storage.list_alerts()) == 1


def test_sql_injection_string_is_just_data(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_DB_PATH", str(tmp_path / "t.db"))
    evil = "x'); DROP TABLE alerts;--"
    storage.save_alert(make_alert(evil))
    assert storage.get_alert(evil) is not None
    assert len(storage.list_alerts()) == 1