import hashlib
import io
import json
import os
import urllib.error

import pytest

import updater


def test_parse_version():
    assert updater.parse_version("v0.4.1") == (0, 4, 1)
    assert updater.parse_version("0.4.1.0") == (0, 4, 1)
    assert updater.parse_version("") == () and updater.parse_version(None) == ()


def test_is_newer():
    assert updater.is_newer("v0.5.0", "0.4.1")
    assert updater.is_newer("v0.4.10", "0.4.9")          # sayısal karşılaştırma, metin değil
    assert not updater.is_newer("v0.4.1", "0.4.1")
    assert not updater.is_newer("v0.4.0", "0.4.1")
    assert not updater.is_newer("", "0.4.1")


def test_pick_latest_skips_drafts_and_sorts_numerically():
    rels = [{"tag_name": "v0.4.9", "html_url": "u9"}, {"tag_name": "v0.4.10", "html_url": "u10"},
            {"tag_name": "v9.9.9", "html_url": "x", "draft": True}, {"tag_name": "nightly"}, "bozuk"]
    assert updater.pick_latest(rels) == {"tag": "v0.4.10", "url": "u10", "assets": {}}
    assert updater.pick_latest([]) is None


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_fetch_latest_reads_releases_and_pins_url_to_repo():
    seen = {}

    def opener(req, timeout=0):
        seen["url"], seen["ua"] = req.full_url, req.get_header("User-agent")
        good = "https://github.com/owner/repo/releases/download/v1.2.0/Gozcu.exe"
        return _Resp(json.dumps([{"tag_name": "v1.2.0", "html_url": "https://evil.example/x", "assets": [
            {"name": "Gozcu.exe", "browser_download_url": good},
            {"name": "Gozcu.exe.sha256", "browser_download_url": "https://evil.example/Gozcu.exe.sha256"},
            {"name": "eksik"}, "bozuk"]}]).encode())

    r = updater.fetch_latest("owner/repo", opener=opener)
    assert seen["url"] == "https://api.github.com/repos/owner/repo/releases?per_page=20" and seen["ua"] == "Gozcu"
    assert r == {"tag": "v1.2.0", "url": "https://github.com/owner/repo/releases",       # başka siteye ait adresler atılır
                 "assets": {"Gozcu.exe": "https://github.com/owner/repo/releases/download/v1.2.0/Gozcu.exe"}}


def test_fetch_latest_errors_become_runtimeerror():
    def http_err(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 403, "rate limit", {}, None)

    def net_err(req, timeout=0):
        raise urllib.error.URLError("ağ yok")

    for op in (http_err, net_err, lambda req, timeout=0: _Resp(b"<html>")):
        with pytest.raises(RuntimeError):
            updater.fetch_latest("o/r", opener=op)


# ---- indirip kurma
EXE = b"MZ" + b"gozcu-yeni-surum" * 5000
BASE = "https://github.com/o/r/releases/download/v9.0.0/"
LATEST = {"tag": "v9.0.0", "url": "", "assets": {"Gozcu.exe": BASE + "Gozcu.exe", "Gozcu.exe.sha256": BASE + "Gozcu.exe.sha256"}}


def serve(exe=EXE, sha=None):
    sha = hashlib.sha256(EXE).hexdigest() if sha is None else sha

    def opener(req, timeout=0):
        return _Resp((sha + "  Gozcu.exe\n").encode() if req.full_url.endswith(".sha256") else exe)
    return opener


def test_download_exe_verifies_hash(tmp_path):
    dest = str(tmp_path / "Gozcu.exe.new")
    msgs = []
    assert updater.download_exe(LATEST, dest, opener=serve(), progress=msgs.append) == hashlib.sha256(EXE).hexdigest()
    with open(dest, "rb") as f:
        assert f.read() == EXE
    assert msgs


@pytest.mark.parametrize("opener", [
    serve(exe=EXE + b"kurcalanmis"),             # özet tutmuyor
    serve(exe=b"<html>hata</html>"),             # Windows programı değil
    serve(exe=b""),                              # boş yanıt
    serve(sha="özet değil"),                     # sha dosyası bozuk
])
def test_download_exe_rejects_bad_files_and_leaves_nothing(tmp_path, opener):
    dest = str(tmp_path / "Gozcu.exe.new")
    with pytest.raises(RuntimeError):
        updater.download_exe(LATEST, dest, opener=opener)
    assert os.listdir(tmp_path) == []


def test_download_exe_needs_both_assets(tmp_path):
    def no_network(req, timeout=0):
        raise AssertionError("ağa çıkılmamalıydı")

    only_exe = {"tag": "v9", "assets": {"Gozcu.exe": BASE + "Gozcu.exe"}}
    with pytest.raises(RuntimeError):
        updater.download_exe(only_exe, str(tmp_path / "x"), opener=no_network)


def test_swap_exe_keeps_old_copy_and_cleanup_removes_it(tmp_path):
    cur, new = tmp_path / "Gozcu.exe", tmp_path / "Gozcu.exe.new"
    cur.write_bytes(b"eski")
    new.write_bytes(b"yeni")
    (tmp_path / "Gozcu.exe.old").write_bytes(b"daha eski")
    updater.swap_exe(str(cur), str(new))
    assert cur.read_bytes() == b"yeni" and (tmp_path / "Gozcu.exe.old").read_bytes() == b"eski" and not new.exists()
    updater.cleanup_leftovers(str(cur))
    assert os.listdir(tmp_path) == ["Gozcu.exe"]


def test_swap_exe_rolls_back_when_new_file_is_missing(tmp_path):
    cur = tmp_path / "Gozcu.exe"
    cur.write_bytes(b"eski")
    with pytest.raises(OSError):
        updater.swap_exe(str(cur), str(tmp_path / "yok.new"))
    assert cur.read_bytes() == b"eski" and os.listdir(tmp_path) == ["Gozcu.exe"]
