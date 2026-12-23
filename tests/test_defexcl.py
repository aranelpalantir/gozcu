"""Defender dışlaması ekleme / kaldırma. Gerçek Defender'a hiçbir test dokunmaz."""
import os

import pytest

import defexcl
import persist
import stealth
import sysdash


def chk(path, real=None, risky=(r"E:\Inen",)):
    return defexcl.check(path, risky, realpath=lambda p: real if real and p == path else p, exists=lambda p: True)


@pytest.mark.parametrize("path", [
    "", "   ", "C:\\", "D:", "D:\\", r"C:\Windows", r"C:\Windows\System32\x.exe", r"C:\Program Files", r"C:\Program Files (x86)",
    r"C:\ProgramData", r"C:\Users", r"C:\Users\kullanici", r"C:\Users\kullanici\AppData", r"C:\Users\kullanici\AppData\Local",
    r"C:\Users\kullanici\AppData\Local\Temp\a", r"C:\Users\kullanici\Downloads", r"C:\Users\kullanici\Downloads\a.exe",
    r"C:\Users\Public\a", r"C:\$Recycle.Bin\a", r"E:\Inen\x", "E:\\Inen", r"D:\a\*", r"D:\a?", r"%TEMP%\a", r"goreli\yol",
    r"\\sunucu\paylasim", r"\\?\C:\Windows", "//sunucu/x", r"D:\a.txt:akis", "D:\\a\nb", r"D:\a\..\..\..", r"C:\x\..\Windows",
    r"C:\Users\kullanici\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"])
def test_refused_paths(path):
    real, err = chk(path)
    assert real == "" and err


@pytest.mark.parametrize("path", [r"D:\Projeler\uygulama", r"C:\Program Files\Oyun", r"C:\Users\kullanici\Documents\kod",
                                  r"D:\Projeler\a'b $(x).exe", r"D:\DownloadsArsivi"])
def test_accepted_paths(path):
    assert chk(path) == (path, "")


def test_link_cannot_bypass_and_real_path_is_used():
    assert chk(r"D:\masum", real=r"C:\Windows\System32")[1]
    assert chk(r"D:\masum", real=r"\\sunucu\c$")[1]
    assert chk(r"D:\kisa~1", real=r"D:\kisa uzun ad") == (r"D:\kisa uzun ad", "")
    assert chk(r"E:\Ust", risky=(r"E:\Ust\Inen",))[1]              # riskli klasörü içeren üst klasör
    assert defexcl.check(r"D:\yok", exists=lambda p: False)[1]


def test_path_never_enters_the_command_text():
    assert "$env:GOZCU_DEFX" in defexcl.PS_ADD and "Remove-MpPreference" in defexcl.PS_REMOVE
    assert "Add-MpPreference" not in defexcl.PS_REMOVE


def test_timers_persist_and_survive_broken_file(tmp_path):
    f = str(tmp_path / "t.json")
    t = defexcl.Timers(f)
    t.set(r"D:\a", 100.0)
    again = defexcl.Timers(f)
    assert again.until(r"d:\A") == 100.0 and again.due(99) == [] and again.due(100) == [r"D:\a"]
    again.drop(r"d:\A")
    assert defexcl.Timers(f).items == {}
    (tmp_path / "t.json").write_text("[1", encoding="utf-8")
    assert defexcl.Timers(f).items == {}


class Defender:
    """Sahte Defender: komutlar listeyi değiştirir."""

    def __init__(self):
        self.paths, self.calls, self.obey = [], [], True

    def run(self, script, timeout=90, env_extra=None):
        p = env_extra["GOZCU_DEFX"]
        self.calls.append(("ekle" if "Add-" in script else "kaldir", p))
        if self.obey:
            if "Add-" in script:
                self.paths.append(p)
            else:
                self.paths.remove(p)
        return 0, "", ""


@pytest.fixture
def dfn(monkeypatch, tmp_path):
    d = Defender()
    monkeypatch.setattr(sysdash, "ADMIN", True)
    monkeypatch.setattr(sysdash, "run_ps", d.run)
    monkeypatch.setattr(sysdash, "DEFX", defexcl.Timers(str(tmp_path / "t.json")))
    monkeypatch.setattr(sysdash, "DEFX_OWN", {})
    monkeypatch.setattr(sysdash, "DEFX_RETRY", {})
    monkeypatch.setattr(sysdash.stealth, "exclusion_paths", lambda reg: list(d.paths))
    monkeypatch.setattr(sysdash.defexcl, "check", lambda p, risky=(): (p, "") if "kotu" not in p else ("", "reddedildi"))
    monkeypatch.setattr(sysdash.time, "sleep", lambda s: None)
    monkeypatch.setitem(sysdash.CACHE, "hidden", sysdash.Cached(lambda: [], 60))
    d.events, d.alerts = [], []
    monkeypatch.setattr(sysdash.MON, "add_event", lambda kind, lvl, msg, **k: d.events.append(msg))
    monkeypatch.setattr(sysdash.MON, "add_alert_cool", lambda key, cool, lvl, msg, **k: d.alerts.append(msg))
    return d


P = r"D:\Projeler\x"


def test_admin_required(monkeypatch):
    monkeypatch.setattr(sysdash, "ADMIN", False)
    monkeypatch.setattr(sysdash, "run_ps", lambda *a, **k: pytest.fail("çalışmamalı"))
    for fn in (sysdash.post_defx_add, sysdash.post_defx_remove):
        with pytest.raises(PermissionError):
            fn({"path": P})


def test_dry_run_and_bad_input_change_nothing(dfn):
    assert sysdash.post_defx_add({"path": P, "hours": 1, "dry": True})["path"] == P
    for b in ({"path": "kotu"}, {"path": P, "hours": 2}, {"path": P, "hours": "1"}, {"path": P, "hours": True}, {"path": P, "hours": None}):
        assert not sysdash.post_defx_add(b)["ok"]
    assert dfn.calls == [] and sysdash.DEFX.items == {}


def test_add_timed_then_expire(dfn):
    assert sysdash.post_defx_add({"path": P, "hours": 1})["ok"]
    until = sysdash.DEFX.until(P)
    assert until > 0 and dfn.paths == [P]
    sysdash.defx_expire(until - 5)
    assert dfn.paths == [P]
    sysdash.defx_expire(until + 1)
    assert dfn.paths == [] and sysdash.DEFX.items == {} and any("doldu" in e for e in dfn.events)


def test_existing_exclusion_is_not_given_a_timer(dfn):
    dfn.paths = [P]
    assert "zaten" in sysdash.post_defx_add({"path": P.upper(), "hours": 1})["error"]
    assert sysdash.DEFX.items == {}


def test_unverified_add_is_reported_as_failure(dfn):
    dfn.obey = False
    r = sysdash.post_defx_add({"path": P, "hours": 4})
    assert not r["ok"] and "listesi değişmedi" in r["error"]
    assert sysdash.DEFX.items == {} and sysdash.DEFX_OWN == {}


def test_externally_removed_exclusion_loses_its_timer(dfn):
    sysdash.post_defx_add({"path": P, "hours": 1})
    dfn.paths.clear()
    sysdash.defx_expire(0)
    dfn.paths.append(P)                                    # sonradan elle süresiz eklendi
    sysdash.defx_expire(9e12)
    assert dfn.paths == [P]


def test_failed_expiry_warns_and_waits_before_retrying(dfn):
    sysdash.post_defx_add({"path": P, "hours": 1})
    dfn.obey, n = False, len(dfn.calls)
    sysdash.defx_expire(9e11)
    sysdash.defx_expire(9e11 + 20)
    assert len(dfn.calls) == n + 1 and len(dfn.alerts) == 1 and sysdash.DEFX.items
    dfn.obey = True
    sysdash.defx_expire(9e11 + 601)
    assert dfn.paths == [] and sysdash.DEFX.items == {}


def test_expiry_waits_for_admin(dfn, monkeypatch):
    sysdash.post_defx_add({"path": P, "hours": 1})
    monkeypatch.setattr(sysdash, "ADMIN", False)
    sysdash.defx_expire(9e11)
    assert dfn.paths == [P] and sysdash.DEFX.items


def test_remove_only_listed_paths(dfn):
    dfn.paths = [P]
    assert not sysdash.post_defx_remove({"path": r"D:\baska"})["ok"] and not sysdash.post_defx_remove({})["ok"]
    assert sysdash.post_defx_remove({"path": P.lower()})["ok"] and dfn.calls == [("kaldir", P)]


def test_own_addition_is_quiet_but_foreign_one_alerts(dfn):
    sysdash.post_defx_add({"path": P, "hours": 0})
    rows = [stealth._row("defex", "Defender dışlaması: Yol", n, n) for n in (P, r"D:\yabanci")]
    alerts, _ = persist.diff({"defex": {}}, stealth.snapshot(rows, {"defex"}))
    assert [a[3] for a in alerts if not sysdash._defx_own(a[0])] == ["yabanci"]


def test_policy_and_non_path_exclusions_are_not_removable():
    class Reg:
        def values(self, path):
            return {"deger": 0}
    rows = stealth.defender_exclusions(Reg())
    assert [r["source"] for r in rows if r["removable"]] == ["Defender dışlaması: Yol"] and len(rows) == 6


def test_real_folder_check(tmp_path):
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    assert defexcl.check(windir)[1] and defexcl.check(str(tmp_path / "yok"))[1]


def test_browse_lists_drives_folders_first_and_parent(tmp_path):
    (tmp_path / "b").mkdir()
    (tmp_path / "a.txt").write_text("x")
    top = defexcl.browse("", ["C:\\", "D:\\"])
    assert [i["path"] for i in top["items"]] == ["C:\\", "D:\\"] and top["up"] is None
    r = defexcl.browse(str(tmp_path), [])
    assert [(i["name"], i["dir"]) for i in r["items"]] == [("b", True), ("a.txt", False)] and r["up"] == str(tmp_path.parent)
    assert defexcl.browse(str(tmp_path / "a.txt"), [])["path"] == str(tmp_path)       # dosya yazılıysa klasörü açılır
    assert defexcl.browse(str(tmp_path), [], limit=1)["cut"]
    assert defexcl.browse(os.path.splitdrive(str(tmp_path))[0] + "\\", [])["up"] == ""


@pytest.mark.parametrize("path", [r"\\sunucu\x", "//sunucu/x", r"\\?\C:\x", "goreli", r"C:\a:b"])
def test_browse_never_opens_network_or_odd_paths(path, monkeypatch):
    monkeypatch.setattr(defexcl.os, "scandir", lambda p: pytest.fail("açılmamalı"))
    assert not sysdash.post_browse({"path": path})["ok"]


def test_browse_missing_folder_is_an_error():
    assert not sysdash.post_browse({"path": r"C:\boyle-bir-klasor-yok-123"})["ok"]
