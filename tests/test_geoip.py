import datetime
import gzip
import io
import os
import urllib.error

import pytest

import geoip


def write_db(folder, ym="2026-11"):
    with gzip.open(os.path.join(folder, f"dbip-country-lite-{ym}.csv.gz"), "wt", encoding="utf-8") as f:
        f.write("1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n")
    with gzip.open(os.path.join(folder, f"dbip-asn-lite-{ym}.csv.gz"), "wt", encoding="utf-8") as f:
        f.write('8.8.8.0,8.8.8.255,15169,"Google LLC"\n')


def test_lookup_country_and_asn(tmp_path):
    write_db(str(tmp_path))
    g = geoip.GeoIP(str(tmp_path))
    g._load()
    assert g.ready
    assert g.lookup("8.8.8.8") == {"cc": "US", "asn": 15169, "org": "Google LLC"}
    assert g.lookup("1.0.0.7") == {"cc": "AU"}
    assert g.lookup("2001:4860:4860::8888") == {"cc": "US"}
    assert g.lookup("9.9.9.9") is None and g.lookup("192.168.1.1") is None and g.lookup("saçma") is None
    assert g.ranges("AU") == ["1.0.0.0-1.0.0.255"]


def test_missing_files_and_reload(tmp_path):
    g = geoip.GeoIP(str(tmp_path))
    g._load()
    assert not g.ready and "yok" in g.status
    assert g.reload() is False
    write_db(str(tmp_path))
    assert g.reload() is True and g.lookup("8.8.8.8")["cc"] == "US"


def test_month_candidates_wraps_year():
    assert geoip.month_candidates(datetime.date(2026, 1, 3)) == ["2026-01", "2025-12", "2025-11"]


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def gz(text):
    return gzip.compress(text.encode())


def test_download_falls_back_to_previous_month(tmp_path):
    asked = []

    def opener(req, timeout=0):
        asked.append(req.full_url)
        assert req.full_url.startswith("https://download.db-ip.com/free/")
        if "2026-12" in req.full_url:                       # bu ay henüz yayımlanmamış
            raise urllib.error.HTTPError(req.full_url, 404, "yok", {}, None)
        return _Resp(gz("1.0.0.0,1.0.0.255,AU\n" * 200))

    today = datetime.date(2026, 12, 2)
    res = geoip.download_latest(str(tmp_path), opener=opener, today=today)
    assert res == {"files": ["dbip-country-lite-2026-11.csv.gz", "dbip-asn-lite-2026-11.csv.gz"], "new": 2}
    assert len(asked) == 4
    assert not [f for f in os.listdir(tmp_path) if f.endswith(".tmp")]


def test_download_skips_when_current_month_present(tmp_path):
    def opener(req, timeout=0):
        raise AssertionError("ağa çıkılmamalıydı")

    for kind in geoip.DL_KINDS:
        with open(os.path.join(tmp_path, f"dbip-{kind}-lite-2026-12.csv.gz"), "wb") as f:
            f.write(b"\x1f\x8b" + b"0" * 4096)
    res = geoip.download_latest(str(tmp_path), opener=opener, today=datetime.date(2026, 12, 2))
    assert res["new"] == 0 and len(res["files"]) == 2


def test_download_rejects_non_gzip_and_keeps_folder_clean(tmp_path):
    with pytest.raises(RuntimeError):
        geoip.download_latest(str(tmp_path), opener=lambda req, timeout=0: _Resp(b"<html>hata</html>"),
                              today=datetime.date(2026, 12, 2))
    assert os.listdir(tmp_path) == []


def test_download_prunes_old_months(tmp_path):
    for ym in ("2026-08", "2026-09", "2026-10"):
        write_db(str(tmp_path), ym)
    geoip.download_latest(str(tmp_path), opener=lambda req, timeout=0: _Resp(gz("x")),
                          today=datetime.date(2026, 11, 20))
    left = sorted(f for f in os.listdir(tmp_path) if "country" in f)
    assert left == ["dbip-country-lite-2026-10.csv.gz", "dbip-country-lite-2026-11.csv.gz"]
