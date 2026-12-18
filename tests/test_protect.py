"""Silinemeyen dosyalar, fidye yazılımı uyarısı, kök sertifikalar, yüklü programlar, oturum açma ve USB izleme."""
import os
import struct
import time

import pytest

import certwatch
import lockfile
import logons
import programs
import ransom
import usbwatch


# ---------------------------------------------------------------- silinemeyen dosyalar
@pytest.mark.parametrize("path", ["C:\\", "C:", "", "  ", r"C:\Windows\System32\drivers\etc\hosts", r"C:\Users",
                                  r"C:\pagefile.sys", r"C:\x\*.txt"])
def test_refusal_blocks_dangerous_paths(path):
    assert lockfile.refusal(path) != ""


def test_refusal_allows_normal_and_blocks_own_files(tmp_path):
    f = tmp_path / "a.txt"
    assert lockfile.refusal(str(f)) == ""
    assert lockfile.refusal(str(tmp_path / "gozcu" / "x"), protected=[str(tmp_path / "gozcu")]) != ""
    assert lockfile.refusal(str(tmp_path), protected=[str(tmp_path / "gozcu")]) != ""     # Gözcü'yü içeren üst klasör
    assert lockfile.refusal(os.environ["USERPROFILE"]) != ""


def test_files_under_caps(tmp_path):
    for i in range(12):
        (tmp_path / f"{i}.txt").write_text("x")
    files, cut = lockfile.files_under(str(tmp_path), limit=5)
    assert len(files) == 5 and cut
    assert lockfile.files_under(str(tmp_path / "0.txt")) == ([str(tmp_path / "0.txt")], False)


def test_lockers_finds_the_process_holding_a_file(tmp_path):
    p = tmp_path / "kilitli.txt"
    with open(p, "w") as f:
        f.write("x")
        f.flush()
        held = lockfile.lockers([str(p)])
        assert os.getpid() in [r["pid"] for r in held]
    assert lockfile.lockers([str(p)]) == []


def test_recycle_and_reboot_use_windows_calls(tmp_path, monkeypatch):
    p = tmp_path / "sil.txt"
    p.write_text("x")
    calls = []

    def shop(op_ptr):
        op = op_ptr._obj
        calls.append((op.wFunc, op.pFrom, op.fFlags))
        os.remove(op.pFrom.rstrip("\0"))
        return 0
    ok, err = lockfile.to_recycle_bin(str(p), shop=shop)
    assert ok and err == "" and calls[0][0] == lockfile.FO_DELETE and calls[0][2] & lockfile.FOF_ALLOWUNDO
    monkeypatch.setattr(lockfile, "has_recycle_bin", lambda path: False)
    assert lockfile.to_recycle_bin(str(tmp_path), shop=shop)[0] is False                # USB / ağ sürücüsü: silme yok
    d = tmp_path / "k"
    (d / "alt").mkdir(parents=True)
    (d / "alt" / "1.txt").write_text("x")
    (d / "2.txt").write_text("x")
    order = []
    ok, n, err = lockfile.delete_on_reboot(str(d), move=lambda path, new, flag: order.append((path, flag)) or True)
    assert ok and n == 4 and all(flag == 4 for _, flag in order)
    assert order[-1][0] == str(d) and order.index((str(d / "alt"), 4)) > order.index((str(d / "alt" / "1.txt"), 4))
    assert lockfile.delete_on_reboot(str(d), move=lambda *a: False)[0] is False


# ---------------------------------------------------------------- fidye yazılımı
class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def det():
    c = Clock()
    d = ransom.Detector(clock=c)
    d.c = c
    return d


def rename(d, old, new):
    d.feed(4, old)
    d.feed(5, new)


def test_extension_change_burst_is_high():
    d = det()
    for i in range(ransom.EXT_CHANGE_HIGH):
        rename(d, rf"C:\Users\x\Documents\b{i}.docx", rf"C:\Users\x\Documents\b{i}.docx.kilitli")
    v = d.verdict()
    assert v["level"] == "high" and v["kind"] == "ext" and v["count"] == ransom.EXT_CHANGE_HIGH and "→" in v["examples"][0]


def test_office_save_pattern_and_dev_folders_are_quiet():
    d = det()
    for i in range(60):
        p = rf"C:\Users\x\Documents\rapor{i}.docx"
        d.feed(1, p)
        rename(d, p, rf"C:\Users\x\Documents\~WRL{i:04d}.tmp")
        rename(d, rf"C:\Users\x\Documents\~WRD{i:04d}.tmp", p)
        d.feed(2, rf"C:\Users\x\Documents\~WRL{i:04d}.tmp")
        rename(d, rf"C:\Users\x\Documents\proje\.git\objects\{i}.txt", rf"C:\Users\x\Documents\proje\.git\objects\{i}.pack")
        rename(d, rf"C:\Users\x\Documents\foto{i}.jpg", rf"C:\Users\x\Documents\foto{i}.JPG")          # yalnızca harf büyüklüğü
    assert d.verdict() is None


def test_ransom_notes_and_encrypted_copies():
    d = det()
    for sub in ("a", "b", "c"):
        d.feed(1, rf"C:\Users\x\Documents\{sub}\HOW_TO_DECRYPT_FILES.txt")
    v = d.verdict()
    assert v["kind"] == "note" and v["level"] == "high"
    d2 = det()
    for i in range(ransom.SWAP_HIGH):
        d2.feed(1, rf"C:\Users\x\Pictures\IMG_{i}.jpg.x8k2")
        d2.feed(2, rf"C:\Users\x\Pictures\IMG_{i}.jpg")
    assert d2.verdict()["kind"] == "swap"
    assert not ransom.is_note("okubeni.txt") and ransom.is_note("README_FOR_DECRYPT.html")


def test_mass_modification_is_warn_and_window_expires():
    d = det()
    for i in range(ransom.MASS_MOD_WARN):
        d.feed(3, rf"C:\Users\x\Music\{i}.mp3")
    v = d.verdict()
    assert v["level"] == "warn" and v["kind"] == "mass"
    d.c.t += ransom.WINDOW + 1
    assert d.verdict() is None


def test_parse_notify_records():
    def rec(action, name, last=False):
        data = name.encode("utf-16-le")
        body = struct.pack("<III", 0, action, len(data)) + data
        pad = (-len(body)) % 4
        nxt = 0 if last else len(body) + pad
        return struct.pack("<III", nxt, action, len(data)) + data + b"\0" * pad
    raw = rec(4, "eski.docx") + rec(5, "yeni.docx.kilitli") + rec(3, r"alt\ç.txt", last=True)
    assert ransom.parse_notify(raw, len(raw)) == [(4, "eski.docx"), (5, "yeni.docx.kilitli"), (3, r"alt\ç.txt")]


def test_folder_watch_reports_real_changes(tmp_path):
    seen = []
    w = ransom.FolderWatch(str(tmp_path), lambda a, p: seen.append((a, os.path.basename(p))))
    w.start()
    for _ in range(50):
        if w.status == "ok":
            break
        time.sleep(0.05)
    time.sleep(0.2)
    (tmp_path / "a.docx").write_text("x")
    os.rename(tmp_path / "a.docx", tmp_path / "a.docx.kilitli")
    for _ in range(40):
        if (5, "a.docx.kilitli") in seen:
            break
        time.sleep(0.05)
    w.stop()
    w.join(3)
    assert w.status == "ok" and (1, "a.docx") in seen and (4, "a.docx") in seen and (5, "a.docx.kilitli") in seen


# ---------------------------------------------------------------- kök sertifikalar
def blob(props):
    return b"".join(struct.pack("<III", pid, 1, len(data)) + data for pid, data in props)


def test_blob_cert_extracts_der():
    assert certwatch.blob_cert(blob([(3, b"\x01" * 20), (0x20, b"DERDATA"), (11, b"x")])) == b"DERDATA"
    assert certwatch.blob_cert(blob([(3, b"\x01" * 20)])) is None and certwatch.blob_cert(b"") is None


def test_cert_snapshot_and_diff():
    stores = {}

    def reader(hive, path):
        return stores.get(path, {})
    user = certwatch.STORES[0][1]
    machine = certwatch.STORES[1][1]
    stores[machine] = {"AA" * 20: blob([(0x20, b"m")])}
    desc = lambda der: {b"m": "Microsoft Root", b"f": "DO_NOT_TRUST_FiddlerRoot — veren: DO_NOT_TRUST", b"e": "Evil CA"}[der]  # noqa: E731
    first = certwatch.snapshot(reader, desc)
    stores[user] = {"BB" * 20: blob([(0x20, b"f")])}
    stores[machine]["CC" * 20] = blob([(0x20, b"e")])
    second = certwatch.snapshot(reader, desc)
    alerts, events = certwatch.diff(first, second, closed=True)
    lv = {k[1].split("|")[0]: lvl for k, lvl, _ in alerts}
    assert lv == {"Kullanıcı": "high", "Bilgisayar": "warn"}
    msg = next(m for k, _, m in alerts if "Kullanıcı" in k[1])
    assert "Fiddler" in msg and "Gözcü kapalıyken" in msg
    alerts, events = certwatch.diff(second, first)
    assert alerts == [] and len(events) == 2
    assert certwatch.diff(second, {}) == ([], [])                                     # okuma hatası: sessiz


def test_real_root_store_is_readable():
    snap = certwatch.snapshot()
    assert snap and all("|" in k for k in snap)


# ---------------------------------------------------------------- yüklü programlar
def test_program_entries_filter_and_dates():
    base = {"DisplayName": "Örnek Uygulama", "DisplayVersion": "1.2", "Publisher": "Örnek A.Ş.", "InstallDate": "20261201",
            "UninstallString": r'"C:\Program Files\Ornek\unins.exe"', "EstimatedSize": 2048}
    e = programs.entry_from(base, 0, "Ornek_is1", "Tüm kullanıcılar", "HKLM")
    assert e["id"] == "HKLM|Ornek_is1" and e["size"] == 2048 * 1024 and e["can_uninstall"] and not e["msi"]
    assert time.strftime("%Y-%m-%d", time.localtime(e["installed"])) == "2026-12-01"
    for extra in ({"SystemComponent": 1}, {"ParentKeyName": "Office"}, {"ReleaseType": "Update"}, {"DisplayName": ""}):
        assert programs.entry_from({**base, **extra}, 0, "x", "s", "HKLM") is None
    msi = programs.entry_from({**base, "WindowsInstaller": 1, "UninstallString": ""}, 0, "{" + "A" * 8 + "-AAAA-AAAA-AAAA-" + "A" * 12 + "}", "s", "HKLM")
    assert msi["msi"] and msi["can_uninstall"]
    written = int((1_800_000_000 + 11644473600) * 1e7)
    assert abs(programs.install_time("", written) - 1_800_000_000) < 1 and programs.install_time("bozuk", 0) == 0
    now = time.time()
    rows = [{"installed": now - 86400}, {"installed": now - 30 * 86400}, {"installed": 0}]
    assert programs.recent(rows, now) == [rows[0]]


@pytest.mark.parametrize("bad", ["", "HKLM", "XX|abc", r"HKLM|..\..\Run", "HKLM|a\\b"])
def test_uninstall_command_rejects_unknown_ids(bad):
    cmd, err = programs.uninstall_command(bad)
    assert cmd == "" and err


def test_real_installed_list_and_command():
    rows = programs.installed()
    assert rows and all(r["name"] for r in rows)
    r = next((r for r in rows if r["can_uninstall"]), None)
    if r:
        cmd, err = programs.uninstall_command(r["id"])
        assert cmd and not err
        if r["msi"]:
            assert "/X{" in cmd


# ---------------------------------------------------------------- oturum açma
def ev(rid, t, eid=4625, ip="8.8.4.4", user="admin", lt=3, st="0xc000006a", proc="-"):
    return {"rid": rid, "id": eid, "t": t, "user": user, "ip": ip, "ws": "", "lt": str(lt), "st": st, "sub": st,
            "proc": proc}


def test_local_failures_name_logon_type_and_process():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    rows = [ev(i, c.t - 60 + i, ip="-", user="kullanici", lt=7, proc=r"C:\Windows\System32\svchost.exe")
            for i in range(2 * logons.SOURCE_HIGH)]
    alerts, _ = w.feed(rows)
    assert len(alerts) == 1 and "bu bilgisayarda" in alerts[0][2]
    assert "Oturum türü: kilit açma (7); süreç: svchost.exe." in alerts[0][2]
    assert "Eski parolayı" not in alerts[0][2]
    # zamanlanmış görev / hizmet: saklanmış eski parola ipucu
    w = logons.LogonWatch(clock=c)
    alerts, _ = w.feed([ev(i, c.t, ip="", user="kullanici", lt=4) for i in range(2 * logons.SOURCE_HIGH)])
    assert "Oturum türü: zamanlanmış görev (4)." in alerts[0][2] and "Eski parolayı saklamış bir zamanlanmış görev" in alerts[0][2]
    assert "süreç" not in alerts[0][2].lower()                                          # '-' süreç yazılmaz


def test_failed_logons_from_internet_raise_high_once_per_batch():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    rows = [ev(i, c.t - 60 + i, user=u) for i, u in enumerate(["admin", "administrator", "user", "test", "admin"])]
    alerts, _ = w.feed(rows)
    assert len(alerts) == 1 and alerts[0][1] == "high" and "8.8.4.4" in alerts[0][2] and "yanlış parola" in alerts[0][2]
    assert "administrator" in alerts[0][2]
    assert w.feed(rows) == ([], [])                                                     # aynı kayıtlar ikinci kez sayılmaz
    assert w.summary()["fails_24h"] == 5


def test_few_local_failures_are_quiet_and_rdp_logons_reported():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    alerts, _ = w.feed([ev(i, c.t, ip="192.168.1.5") for i in range(3)])
    assert alerts == []
    alerts, events = w.feed([ev(10, c.t, eid=4624, lt=10, ip="192.168.1.5", user="kullanici"),
                             ev(11, c.t, eid=4624, lt=10, ip="1.1.1.1", user="kullanici"),
                             ev(12, c.t, eid=4624, lt=5, ip="", user="SYSTEM")])
    assert len(events) == 1 and "192.168.1.5" in events[0][1]
    assert len(alerts) == 1 and alerts[0][1] == "warn" and "1.1.1.1" in alerts[0][2]
    assert [r["ip"] for r in w.summary()["rdp"]] == ["1.1.1.1", "192.168.1.5"]


def test_summary_lists_recent_failures_newest_first():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    w.feed([ev(1, c.t - 90000, ip="203.0.113.9"),                                       # 24 saatten eski: listelenmez
            ev(2, c.t - 120, ip="-", user="kullanici", lt=7, proc=r"C:\Windows\System32\LogonUI.exe"),
            ev(3, c.t - 60, ip="192.168.1.20", lt=3),
            ev(4, c.t - 30, ip="8.8.4.4", lt=10)])
    f = w.summary()["fails"]
    assert [r["where"] for r in f] == ["internet", "yerel ağ", "bu bilgisayar"]
    assert f[2] == {"t": c.t - 120, "user": "kullanici", "ip": "", "ws": "", "where": "bu bilgisayar", "lt": 7,
                    "type": "kilit açma", "proc": "LogonUI.exe", "why": "yanlış parola", "probe": ""}
    w.feed([ev(100 + i, c.t, ip="198.51.100.1") for i in range(logons.FAILS_SHOWN + 5)])
    s = w.summary()
    assert len(s["fails"]) == logons.FAILS_SHOWN and s["fails_24h"] == logons.FAILS_SHOWN + 8


def test_password_spraying_from_many_sources():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    alerts, _ = w.feed([ev(i, c.t, ip=f"198.51.100.{i % 10}") for i in range(logons.TOTAL_HIGH)])
    assert any(k == ("logon", "spray") for k, _, _ in alerts)
    c.t += 86400 + 1
    w.feed([])
    assert w.summary()["fails_24h"] == 0


# ---------------------------------------------------------------- USB
@pytest.mark.parametrize("name,kid", [
    (r"\\?\HID#VID_1234&PID_ABCD&MI_00#7&1a&0&0000#{884b96c3}", "VID_1234 PID_ABCD"),
    (r"\\?\HID#{00001124-0000-1000-8000-00805f9b34fb}_VID&00021234_PID&abcd#9&x#{884b}", r"HID#{00001124-0000-1000-8000-00805F9B34FB}_VID&00021234_PID&ABCD"),
    (r"\\?\ACPI#PNP0303#4&2a7f&0#{884b}", "ACPI#PNP0303"), (r"\\?\Root#RDP_KBD#0000#{884b}", ""),
])
def test_keyboard_ids(name, kid):
    assert usbwatch.keyboard_id(name) == kid


def test_usb_watch_seeds_then_alerts_on_new_keyboard(tmp_path):
    p = str(tmp_path / "usb.json")
    c = Clock()
    w = usbwatch.UsbWatch(p, clock=c)
    assert w.check({"ACPI#PNP0303": "x"}, {}) == ([], [])                               # ilk çalıştırma: referans
    alerts, events = w.check({"ACPI#PNP0303": "x", "VID_1234 PID_5678": "y"}, {"E:\\": {"label": "YEDEK", "fs": "FAT32"}})
    assert len(alerts) == 1 and "BadUSB" in alerts[0][2] and alerts[0][0] == ("usb", "kbd", "VID_1234 PID_5678")
    assert events == [("info", "USB bellek takıldı: E:\\ YEDEK · FAT32")]
    again = usbwatch.UsbWatch(p, clock=c)
    assert again.check({"VID_1234 PID_5678": "y"}, {})[0] == []                         # artık biliniyor (kalıcı)
    alerts, events = w.check({"ACPI#PNP0303": "x"}, {})
    assert alerts == [] and events and "çıkarıldı" in events[0][1]


def test_real_keyboards_list_is_a_dict():
    assert isinstance(usbwatch.keyboards(), dict)


def test_new_categories_are_in_daily_summary():
    import summary
    cats = dict(summary.CHANGES)
    assert {"ransom", "rootca", "logon", "usb"} <= set(cats)
