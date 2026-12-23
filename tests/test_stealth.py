"""Gizli kalıcılık kaynakları (IFEO, AppInit, WMI) ve Defender ayarları."""
import pytest

import persist
import stealth

NT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
NT32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion"
IFEO = NT + r"\Image File Execution Options"
DEF = r"SOFTWARE\Microsoft\Windows Defender"


class FakeReg:
    def __init__(self, data=None, denied=()):
        self.data, self.denied = data or {}, denied

    def values(self, path):
        if path.startswith(tuple(self.denied)):
            raise PermissionError(5, "erişim engellendi")
        return dict(self.data.get(path, {}))

    def subkeys(self, path):
        pre = path + "\\"
        return sorted({p[len(pre):].split("\\")[0] for p in self.data if p.startswith(pre)})


def sus(cmd):
    return "\\temp\\" in cmd.lower()


def watch(prev, cur, **kw):
    """İki kayıt defteri durumu arasındaki uyarı ve olaylar (WMI boş)."""
    a, b = (stealth.collect(FakeReg(d), list, sus) for d in (prev, cur))
    return persist.diff(stealth.snapshot(a[0], a[1]), stealth.snapshot(b[0], b[1]), sus, False, stealth.high_keys(b[0]), **kw)


def test_ifeo_debugger_filter_subkey_silent_exit_and_dedupe():
    reg = FakeReg({IFEO + r"\taskmgr.exe": {"Debugger": r"C:\Program Files\PE\procexp64.exe"},
                   NT32 + r"\Image File Execution Options\taskmgr.exe": {"Debugger": r"C:\Program Files\PE\procexp64.exe"},
                   IFEO + r"\SETHC.EXE": {"debugger": "cmd.exe"},
                   IFEO + r"\app.exe\0": {"Debugger": "x.exe", "FilterFullPath": r"C:\a\app.exe"},
                   IFEO + r"\normal.exe": {"MitigationOptions": 256},
                   NT + r"\SilentProcessExit\notepad.exe": {"MonitorProcess": "izle.exe"}})
    rows = {r["name"]: r for r in stealth.ifeo(reg)}
    assert len(stealth.ifeo(reg)) == 4
    assert set(rows) == {"taskmgr.exe", "SETHC.EXE", r"app.exe\0", "notepad.exe"}
    assert rows["SETHC.EXE"]["high"] and not rows["taskmgr.exe"]["high"]


def test_one_protected_ifeo_subkey_does_not_hide_the_rest():
    reg = FakeReg({IFEO + r"\korumali.exe": {"x": 1}, IFEO + r"\a.exe": {"Debugger": "b.exe"}}, denied=[IFEO + r"\korumali.exe"])
    rows, ok, notes = stealth.collect(reg, list)
    assert [r["name"] for r in rows] == ["a.exe"] and "ifeo" in ok and notes == []


def test_first_ever_entry_alerts_although_previous_list_was_empty():
    alerts, events = watch({}, {IFEO + r"\utilman.exe": {"Debugger": r"C:\Windows\System32\cmd.exe"}})
    assert events == [] and len(alerts) == 1
    key, lvl, msg, name = alerts[0]
    assert key[:2] == ("persist", "ifeo") and lvl == "high" and name == "utilman.exe" and "cmd.exe" in msg


def test_removing_the_last_entry_is_an_event():
    alerts, events = watch({IFEO + r"\a.exe": {"Debugger": "b.exe"}}, {})
    assert alerts == [] and len(events) == 1 and "kaldırıldı" in events[0][1]


def test_appinit_empty_is_quiet_and_enabling_load_is_a_change():
    key = NT + r"\Windows"
    assert stealth.appinit(FakeReg({key: {"AppInit_DLLs": "", "LoadAppInit_DLLs": 0}})) == []
    off = {key: {"AppInit_DLLs": r"C:\a\x.dll", "LoadAppInit_DLLs": 0}}
    on = {key: {"AppInit_DLLs": r"C:\a\x.dll", "LoadAppInit_DLLs": 1}}
    assert [r["enabled"] for r in stealth.appinit(FakeReg(off))] == [False]
    alerts, _ = watch(off, on)
    assert len(alerts) == 1 and "komutu değişti" in alerts[0][2]


def test_wmi_rows_levels_binding_and_long_script():
    base = {"ns": "root/subscription", "exe": None, "cmd": None, "text": None, "file": None, "bound": True, "q": "SELECT * FROM X"}
    rows = stealth.wmi_rows([{"ok": True, "rows": [
        {**base, "cls": "CommandLineEventConsumer", "name": "a", "cmd": r"C:\Araclar\a.exe -x"},
        {**base, "cls": "ActiveScriptEventConsumer", "name": "b", "text": "k" * 5000},
        {**base, "cls": "ActiveScriptEventConsumer", "name": "c", "text": "k" * 4999 + "z", "bound": False}]}])
    a, b, c = rows
    assert not a["high"] and "[olay: SELECT * FROM X]" in a["cmd"]
    assert b["high"] and len(b["cmd"]) < 1600 and b["cmd"] != c["cmd"]        # kısaltılan kısımdaki fark da görülür
    assert c["enabled"] is False
    assert stealth.wmi_rows([{"ok": True, "rows": []}]) == []
    single = stealth.wmi_rows([{"ok": True, "rows": {**base, "cls": "CommandLineEventConsumer", "name": "t", "cmd": "x"}}])
    assert len(single) == 1


@pytest.mark.parametrize("bad", [[], [{}], [{"ok": False}], ["x"]])
def test_wmi_unexpected_output_is_an_error_not_an_empty_list(bad):
    with pytest.raises(ValueError):
        stealth.wmi_rows(bad)


def test_exclusions_risk():
    reg = FakeReg({DEF + r"\Exclusions\Paths": {"C:\\": 0, r"D:\Projeler": 0, r"C:\Users\kullanici\AppData\Local\Temp": 0},
                   DEF + r"\Exclusions\Extensions": {".exe": 0, "log": 0},
                   DEF + r"\Exclusions\Processes": {"derle.exe": 0}})
    high = {r["name"]: r["high"] for r in stealth.defender_exclusions(reg, sus)}
    assert high == {"C:\\": True, r"D:\Projeler": False, r"C:\Users\kullanici\AppData\Local\Temp": True,
                    ".exe": True, "log": False, "derle.exe": False}


def test_new_exclusion_and_realtime_off_alert():
    alerts, _ = watch({}, {DEF + r"\Exclusions\Paths": {r"D:\Projeler": 0},
                           DEF + r"\Real-Time Protection": {"DisableRealtimeMonitoring": 1}})
    lv = {a[0][1]: (a[1], a[2]) for a in alerts}
    assert lv["defex"][0] == "warn" and "taramaz" in lv["defex"][1]
    assert lv["defrt"][0] == "high"


def test_unreadable_source_is_left_out_so_admin_restart_does_not_alert():
    def wmi_fail():
        raise RuntimeError("WMI hizmeti yanıt vermedi")
    excl = {DEF + r"\Exclusions\Paths": {r"D:\Projeler": 0}}
    rows, ok, notes = stealth.collect(FakeReg(excl, denied=[DEF + r"\Exclusions"]), wmi_fail)
    assert rows == [] and ok == {"ifeo", "appinit", "defrt"}
    assert any("yönetici" in n for n in notes) and any("okunamadı" in n for n in notes)
    rows2, ok2, _ = stealth.collect(FakeReg(excl), list)
    assert "defex" in ok2
    assert persist.diff(stealth.snapshot(rows, ok), stealth.snapshot(rows2, ok2)) == ([], [])


def test_real_registry_is_readable():
    rows, ok, _ = stealth.collect(stealth.Registry(), list)
    assert {"ifeo", "appinit", "defrt"} <= ok and isinstance(rows, list)
