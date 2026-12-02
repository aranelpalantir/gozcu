import json

import settings
from settings import Settings, clean


def test_defaults():
    v = clean({})
    assert v == {k: s[0] for k, s in settings.SPEC.items()}
    assert v["update_check"] is False


def test_clamps_to_range_and_keeps_int():
    v = clean({"cpu_pct": 5, "mem_pct": 500, "cpu_secs": "45"})
    assert v["cpu_pct"] == 50 and v["mem_pct"] == 100
    assert v["cpu_secs"] == 45 and isinstance(v["cpu_secs"], int)


def test_ignores_garbage_and_unknown_keys():
    v = clean({"cpu_pct": "abc", "disk_pct": None, "mem_pct": float("nan"), "nope": 1})
    assert v["cpu_pct"] == 90 and v["disk_pct"] == 95 and v["mem_pct"] == 92
    assert "nope" not in v


def test_temp_high_stays_above_warn():
    v = clean({"temp_warn": 100, "temp_high": 90})
    assert v["temp_high"] > v["temp_warn"]


def test_partial_update_keeps_other_values(tmp_path):
    s = Settings(str(tmp_path / "settings.json"))
    assert s.update({"cpu_pct": 75}) == (True, "")
    assert s.update({"update_check": 1}) == (True, "")
    assert s.get("cpu_pct") == 75 and s.get("update_check") is True
    again = Settings(str(tmp_path / "settings.json"))        # diskten geri okunur
    assert again.get("cpu_pct") == 75 and again.get("update_check") is True


def test_corrupt_file_falls_back_to_defaults(tmp_path):
    p = tmp_path / "settings.json"
    p.write_text("{bozuk", encoding="utf-8")
    assert Settings(str(p)).get("cpu_pct") == 90
    p.write_text(json.dumps([1, 2]), encoding="utf-8")
    assert Settings(str(p)).get("mem_pct") == 92
