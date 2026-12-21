"""İnceleme sonrası sertleştirmeler: yol atlatma, PIN konumları, istek kaçırma, yanlış alarmlar, kaynak kullanımı."""
import http.client
import json
import os
import socket
import threading
import time

import pytest

import auth
import etwnet
import lanwatch
import lockfile
import logons
import persist
import ransom
import sysdash
import syspath
import updater
import usbwatch

B = chr(92)


# ---------------------------------------------------------------- yardımcı programlar tam yolla çağrılır
def test_helpers_use_absolute_system_paths(monkeypatch):
    assert os.path.isabs(syspath.POWERSHELL) and os.path.isfile(syspath.POWERSHELL)
    assert syspath.SYS32.lower().endswith("system32") and os.path.isfile(syspath.exe("netsh.exe"))
    seen = {}

    class R:
        returncode, stdout, stderr = 0, b"", b""

    def fake_run(args, **kw):
        seen["exe"], seen["cwd"] = args[0], kw.get("cwd")
        return R()
    monkeypatch.setattr(sysdash.subprocess, "run", fake_run)
    sysdash.run_ps("1")
    assert seen["exe"] == syspath.POWERSHELL and seen["cwd"] == syspath.SYS32
    assert sysdash.self_command("--x")[2] == syspath.SYS32          # yeniden başlatma kullanıcı klasöründen yapılmaz


# ---------------------------------------------------------------- silinemeyen dosyalar: yol biçimleri
@pytest.mark.parametrize("path", [
    B * 2 + "." + B + "C:" + B + "Windows" + B + "System32" + B + "drivers" + B + "etc" + B + "hosts",
    B * 2 + "localhost" + B + "C$" + B + "Windows" + B + "notepad.exe",
    B * 2 + "?" + B + "C:" + B + "Windows" + B + "notepad.exe",
    "C:" + B + "PROGRA~1" + B + "WindowsApps", "C:" + B + "PROGRA~1", "C:" + B + "PROGRA~3",
    "C:" + B + "Documents and Settings", "C:" + B + "Windows::$INDEX_ALLOCATION",
    "C:" + B + "WINDOWS." + B + "notepad.exe", "C:/Windows/notepad.exe", "C:" + B + "Users" + B + ".." + B + "Windows" + B + "x",
])
def test_refusal_cannot_be_bypassed_by_path_form(path):
    assert lockfile.refusal(path) != "", path


def test_refusal_resolves_junction_to_protected_folder(tmp_path):
    target = tmp_path / "gozcu-veri"
    target.mkdir()
    link = tmp_path / "baglanti"
    import subprocess
    r = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True)
    if r.returncode != 0:
        pytest.skip("bağlantı noktası oluşturulamadı")
    assert lockfile.refusal(str(link / "pin.json"), protected=[str(target)]) != ""      # bağlantı üzerinden korunan klasöre
    assert lockfile.resolve(str(link / "x.txt")).lower() == str(target / "x.txt").lower()
    assert lockfile.refusal(str(tmp_path / "serbest.txt"), protected=[str(target)]) == ""


# ---------------------------------------------------------------- silme işlemleri bağlantı noktalarının içine girmez
def _junction(link, target):
    import _winapi
    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError:
        pytest.skip("bağlantı noktası oluşturulamadı")


def _old(p):
    p.write_text("eski")
    t = time.time() - 3 * 86400
    os.utime(p, (t, t))


def test_clean_dir_does_not_follow_junction(tmp_path):
    victim = tmp_path / "baska-yer"
    victim.mkdir()
    _old(victim / "onemli.txt")
    temp = tmp_path / "Temp"
    temp.mkdir()
    _old(temp / "cop.tmp")
    _junction(temp / "tuzak", victim)
    freed, removed, skipped = sysdash.clean_dir(str(temp))
    assert removed == 1 and not (temp / "cop.tmp").exists()               # kendi eski dosyası silinir
    assert (victim / "onemli.txt").exists()                                # bağlantının hedefine dokunulmaz
    assert lockfile.is_reparse(str(temp / "tuzak"))


def test_dir_size_does_not_count_junction_target(tmp_path):
    victim = tmp_path / "baska-yer"
    victim.mkdir()
    (victim / "buyuk.bin").write_bytes(b"x" * 5000)
    d = tmp_path / "hedef"
    d.mkdir()
    (d / "a.txt").write_bytes(b"x" * 10)
    _junction(d / "tuzak", victim)
    total, stale, files, approx = sysdash._dir_size(str(d), time.time() + 5)
    assert (total, files) == (10, 1)


def test_delete_on_reboot_marks_junction_but_not_its_target(tmp_path):
    victim = tmp_path / "node-paketleri"
    (victim / "alt").mkdir(parents=True)
    (victim / "alt" / "paket.js").write_text("x")
    d = tmp_path / "proje"
    (d / "kod").mkdir(parents=True)
    (d / "kod" / "a.py").write_text("x")
    _junction(d / "node_modules", victim)
    order = []
    ok, n, err = lockfile.delete_on_reboot(str(d), move=lambda path, new, flag: order.append(path) or True)
    marked = [os.path.normcase(p) for p in order]
    assert ok and os.path.normcase(str(d / "node_modules")) in marked      # bağlantının kendisi silinir
    assert not any(p.startswith(os.path.normcase(str(victim))) for p in marked)
    assert not any("paket.js" in p for p in marked)                        # hedefteki dosyalar işaretlenmez
    assert marked.index(os.path.normcase(str(d / "kod" / "a.py"))) < marked.index(os.path.normcase(str(d / "kod")))
    assert marked[-1] == os.path.normcase(str(d))
    # kökün kendisi bir bağlantıysa yalnızca bağlantı işaretlenir
    order.clear()
    lockfile.delete_on_reboot(str(d / "node_modules"), move=lambda path, new, flag: order.append(path) or True)
    assert order == [str(d / "node_modules")]


# ---------------------------------------------------------------- PIN: iki konum, silinince bırakma
@pytest.fixture(autouse=True)
def fast_hash(monkeypatch):
    monkeypatch.setattr(auth, "ITERATIONS", 1000)


def test_pin_set_in_user_mode_survives_elevation_and_is_migrated(tmp_path):
    user, admin = str(tmp_path / "kullanici" / "pin.json"), str(tmp_path / "yonetici" / "pin.json")
    a = auth.PinAuth(user, fallback=admin)
    a.set_pin("4821")
    elevated = auth.PinAuth(admin, fallback=user)              # "yönetici olarak yeniden başlat"
    assert elevated.enabled and elevated.login("4821")[0]
    assert not os.path.exists(user) or elevated.source == user
    back = auth.PinAuth(user, fallback=admin)                  # yeniden standart mod: öbür konumdaki PIN görülür
    assert back.enabled and back.login("4821")[0]


@pytest.mark.parametrize("sddl, ok", [
    ("O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", True),
    ("O:SYD:PAI(A;ID;FA;;;BA)(A;ID;FA;;;SY)", True),                      # devralınmış izinler
    ("O:BAD:PAI(D;OICI;FA;;;WD)(A;OICI;FA;;;BA)", True),                   # reddeden girdi zararsız
    ("O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;WD)", False),  # önceden bırakılmış Everyone izni
    ("O:BAD:PAI(A;OICI;FA;;;BA)(A;;0x1301bf;;;S-1-5-21-1-2-3-1001)", False),  # başka bir hesap
    ("O:S-1-5-21-1-2-3-1001D:PAI(A;OICI;FA;;;BA)", False),                # sahibi başka bir hesap
    ("O:BAD:NO_ACCESS_CONTROL", False), ("O:BAD:P", False), ("", False),
    ("O:BAD:PAI(XA;;FA;;;BA;(x))", False),
])
def test_pin_folder_admin_only_check(sddl, ok):
    assert auth.PinAuth.admin_only(sddl) is ok


def test_set_dacl_removes_foreign_permissions(tmp_path):
    import subprocess
    d = tmp_path / "Gozcu"
    d.mkdir()
    subprocess.run([syspath.exe("icacls.exe"), str(d), "/grant", "*S-1-5-32-545:(OI)(CI)F"], capture_output=True)
    assert "BU" in syspath.read_sddl(str(d))                                  # başkasının bıraktığı izin
    syspath.set_dacl(str(d), "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;AU)")   # AU: test sonrası silinebilsin
    after = syspath.read_sddl(str(d))
    assert "BU" not in after and "(A;OICI;FA;;;AU)" in after
    assert not auth.PinAuth.admin_only(after)                                 # sahibi test kullanıcısı


def _protected_pin(tmp_path, monkeypatch, secured):
    path = str(tmp_path / "ProgramData" / "Gozcu" / "pin.json")
    monkeypatch.setattr(auth.PinAuth, "_secure_dir", lambda self, folder: True)
    auth.PinAuth(path, protect=True).set_pin("4821")
    monkeypatch.setattr(auth.PinAuth, "_secure_dir", lambda self, folder: secured)
    return path, auth.PinAuth(path, protect=True)


def test_pin_in_unverified_folder_keeps_panel_locked(tmp_path, monkeypatch):
    path, a = _protected_pin(tmp_path, monkeypatch, secured=False)
    assert a.enabled and not a.check(None) and a.login("4821")[0] is None    # konmuş olabilecek PIN'e güvenilmez
    assert "kilitli" in a.load_error
    os.remove(path)                                                          # başka bir hesap dosyayı silerse
    assert a.enabled and not a.check(None)                                   # PIN bırakılmaz
    assert a.set_pin("1234")[0] is False                                     # güvensiz klasöre yeni PIN yazılmaz


def test_pin_removed_from_verified_folder_is_released(tmp_path, monkeypatch):
    path, a = _protected_pin(tmp_path, monkeypatch, secured=True)
    assert a.enabled and a.secured and a.login("4821")[0]
    os.remove(path)                                                          # yönetici --reset-pin çalıştırdı
    assert a.check(None) and not a.enabled


def test_admin_pin_location_does_not_come_from_environment():
    assert os.path.isdir(syspath.PROGRAMDATA)
    assert os.path.normcase(sysdash._PIN_ADMIN).startswith(os.path.normcase(syspath.PROGRAMDATA))


def test_unreadable_pin_in_other_location_keeps_panel_locked(tmp_path, monkeypatch):
    user, admin = str(tmp_path / "u" / "pin.json"), str(tmp_path / "a" / "pin.json")
    real = auth.PinAuth._read

    def deny(path):
        if path == admin:
            raise PermissionError("erişim yok")
        return real(path)
    monkeypatch.setattr(auth.PinAuth, "_read", staticmethod(deny))
    a = auth.PinAuth(user, fallback=admin)
    assert a.enabled and not a.check("") and "yönetici" in a.load_error and a.login("0000")[0] is None


def test_running_instance_drops_pin_when_file_is_deleted(tmp_path, monkeypatch):
    a = auth.PinAuth(str(tmp_path / "pin.json"))
    a.set_pin("4821")
    assert not a.check("")
    os.remove(a.path)                                          # yönetici: Gozcu.exe --reset-pin
    a._gone_t = 0
    assert a.check("") and not a.enabled


def test_reset_reports_failure_and_idle_overflow_is_safe(tmp_path, monkeypatch):
    assert auth.PinAuth._idle(1e999) == auth.IDLE_DEFAULT and auth.PinAuth._idle("x") == auth.IDLE_DEFAULT
    a = auth.PinAuth(str(tmp_path / "pin.json"), fallback=str(tmp_path / "b" / "pin.json"))
    a.set_pin("4821")
    monkeypatch.setattr(auth.os, "remove", lambda p: (_ for _ in ()).throw(PermissionError("yetki yok")))
    with pytest.raises(OSError):
        a.reset()
    assert a.enabled                                           # silinemediyse "kaldırıldı" denmez


# ---------------------------------------------------------------- HTTP: istek kaçırma
@pytest.fixture
def raw(monkeypatch):
    server = sysdash.Server(("127.0.0.1", 0), sysdash.Handler)
    port = server.server_address[1]
    monkeypatch.setattr(sysdash, "PORT", port)
    ran = []
    monkeypatch.setitem(sysdash.POST_ROUTES, "/api/quit", lambda b: ran.append("quit") or {"ok": True})
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def send(data):
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(data)
        out = b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                out += chunk
        except OSError:           # zaman aşımı ya da sunucu bağlantıyı kesti (okunmamış gövde varken kapatınca RST gelir)
            pass
        s.close()
        return out
    send.port, send.ran = port, ran
    yield send
    server.shutdown()
    server.server_close()


def test_oversized_body_closes_connection_instead_of_smuggling(raw):
    host = f"Host: 127.0.0.1:{raw.port}\r\n".encode()
    smuggled = (b"POST /api/quit HTTP/1.1\r\n" + host + b"X-Token: " + sysdash.TOKEN.encode()
                + b"\r\nContent-Length: 2\r\n\r\n{}")
    body = b"A" * (1024 * 1024 + 10 - len(smuggled)) + smuggled
    out = raw(b"POST /api/kill HTTP/1.1\r\n" + host + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    time.sleep(0.3)
    assert raw.ran == []                                     # gövdenin içine gizlenen ikinci istek çalışmadı
    assert out == b"" or (out.startswith(b"HTTP/1.1 413") and out.count(b"HTTP/1.1") == 1)
    for bad in (b"-1", b"abc"):
        out = raw(b"POST /api/kill HTTP/1.1\r\n" + host + b"Content-Length: " + bad + b"\r\n\r\n")
        assert out.startswith(b"HTTP/1.1 400")


def test_normal_post_still_works_over_keepalive(raw):
    c = http.client.HTTPConnection("127.0.0.1", raw.port, timeout=5)
    for _ in range(2):
        c.request("POST", "/api/quit", body=b"{}", headers={"X-Token": sysdash.TOKEN})
        r = c.getresponse()
        assert r.status == 200 and json.loads(r.read())["ok"] is True
    c.close()
    assert raw.ran == ["quit", "quit"]


# ---------------------------------------------------------------- kaldırıcı: kullanıcı kayıtları yükseltilmiş çalışmaz
def test_per_user_uninstall_is_not_run_elevated(monkeypatch):
    started = []
    monkeypatch.setattr(sysdash, "ADMIN", True)
    monkeypatch.setattr(sysdash.programs, "run_uninstall", lambda cmd: started.append(("kaldırıcı", cmd)))
    monkeypatch.setattr(sysdash.subprocess, "Popen", lambda args, **kw: started.append(("ayarlar", args)))
    assert sysdash.post_program_uninstall({"id": "HKCU|Kotu", "dry": True}) == {"ok": True, "settings": True, "cmd": ""}
    assert started == []
    r = sysdash.post_program_uninstall({"id": "HKCU|Kotu"})
    assert r["settings"] and started == [("ayarlar", [syspath.EXPLORER, "ms-settings:appsfeatures"])]


# ---------------------------------------------------------------- güncelleme: ön ek sürümler
def test_prerelease_suffix_is_not_newer_than_final():
    assert not updater.is_newer("v0.6.0-rc1", "0.6.0") and not updater.is_newer("v0.6.0+build7", "0.6.0")
    assert updater.is_newer("v0.6.1-rc1", "0.6.0") and updater.parse_version("v10.2") == (10, 2)


# ---------------------------------------------------------------- fidye dedektörü: gündelik toplu işlemler
class Clock:
    t = 1000.0

    def __call__(self):
        return self.t


def det():
    c = Clock()
    d = ransom.Detector(clock=c)
    d.c = c
    return d


DOCS = "C:" + B + "Users" + B + "x" + B + "Documents" + B
PICS = "C:" + B + "Users" + B + "x" + B + "Pictures" + B


def test_everyday_bulk_operations_do_not_alert():
    d = det()
    for i in range(40):                                      # .jpg -> .jpeg toplu yeniden adlandırma
        d.feed(4, PICS + f"IMG_{i}.jpg", src=1)
        d.feed(5, PICS + f"IMG_{i}.jpeg", src=1)
    for i in range(200):                                     # 200 fotoğraf kopyalama: eklendi + değişti
        d.feed(1, PICS + f"yeni{i}.jpg", src=1)
        d.feed(3, PICS + f"yeni{i}.jpg", src=1)
    for i in range(60):                                      # git checkout: 60 .md silindi, 60 .py eklendi
        d.feed(2, DOCS + "proje" + B + f"eski{i}.md", src=2)
        d.feed(1, DOCS + "proje" + B + f"modul{i}.py", src=2)
    for name in ("how-to-install.html", "howto_backup.html", "restore-guide.txt"):      # arşivden çıkan belgeler
        d.feed(1, DOCS + "kılavuz" + B + name, src=2)
    assert d.verdict() is None


def test_real_patterns_still_alert_and_rename_pairs_do_not_cross_threads():
    d = det()
    for i in range(30):                                      # iki izleyiciden iç içe gelen yeniden adlandırmalar
        d.feed(4, DOCS + f"rapor{i}.docx", src="belgeler")
        d.feed(4, PICS + f"foto{i}.tmp", src="resimler")
        d.feed(5, DOCS + f"rapor{i}.docx.kilitli", src="belgeler")
        d.feed(5, PICS + f"foto{i}.tmp2", src="resimler")
    v = d.verdict()
    assert v and v["kind"] == "ext" and v["count"] == 30
    d2 = det()
    for i in range(25):                                      # şifreli kopya yazılıp asıl silinir (iki adlandırma biçimi)
        d2.feed(1, DOCS + (f"b{i}.docx.x9" if i % 2 else f"b{i}.x9"), src=1)
        d2.feed(2, DOCS + f"b{i}.docx", src=1)
    assert d2.verdict()["kind"] == "swap"
    d3 = det()
    for sub in ("a", "b", "c"):
        d3.feed(1, DOCS + sub + B + "README_DECRYPT.txt", src=1)
    assert d3.verdict()["kind"] == "note"
    d4 = det()
    for _ in range(ransom.OVERFLOW_WARN):
        d4.feed(0, DOCS.rstrip(B), src=1)
    assert d4.verdict()["kind"] == "overflow" and d4.verdict()["level"] == "warn"


def test_auto_suspend_needs_strong_evidence(monkeypatch):
    suspended = []

    class P:
        def __init__(self, pid=None):
            self.pid = pid

        def suspend(self):
            suspended.append(self.pid)

        def create_time(self):
            return 1000.0

        def name(self):
            return "x7.exe"

        def username(self):
            return "PC\\kullanici"
    monkeypatch.setattr(sysdash.psutil, "Process", P)
    monkeypatch.setattr(sysdash, "persist_alert", lambda ev: None)
    monkeypatch.setattr(sysdash, "NOTIFY", None)
    monkeypatch.setattr(sysdash, "SUPPRESS", {})
    monkeypatch.setattr(sysdash, "MON", sysdash.Monitor())
    monkeypatch.setattr(sysdash.SETTINGS, "v", {**sysdash.SETTINGS.v, "ransom_suspend": True})
    high = {"level": "high", "kind": "ext", "count": 30, "examples": [], "text": "30 belge"}

    def run(suspect, sig):
        d = ransom.Detector()
        monkeypatch.setattr(d, "verdict", lambda now=None: high)
        monkeypatch.setitem(sysdash.RANSOM, "det", d)
        monkeypatch.setattr(sysdash, "_ransom_suspect", lambda: suspect)
        monkeypatch.setattr(sysdash, "sig_of", lambda exe: sig)
        sysdash.MON.alert_cool.clear()
        return sysdash._ransom_check()

    guess = {"pid": 11, "name": "yedek.exe", "exe": "C:/y.exe", "how": "tahmin", "strong": False}
    word = {"pid": 12, "name": "winword.exe", "exe": "C:/w.exe", "how": "tutuyor", "strong": True}
    evil = {"pid": 13, "name": "x7.exe", "exe": "C:/x7.exe", "how": "tutuyor", "strong": True, "created": 1000.0}
    assert run(guess, {"s": "NotSigned"})["suspended"] is False          # yalnızca tahmin: dokunma
    assert run(word, {"s": "Valid"})["suspended"] is False               # imzalı program: dokunma
    assert run({**evil, "name": "notepad.exe"}, {"s": "Package"})["suspended"] is False   # Mağaza paketi: dokunma
    assert run(evil, None)["suspended"] is False                         # imza henüz bilinmiyor: dokunma
    assert run({**evil, "name": "explorer.exe"}, {"s": "NotSigned"})["suspended"] is False
    assert suspended == []
    assert run(evil, {"s": "NotSigned"})["suspended"] is True and suspended == [13]
    monkeypatch.setattr(sysdash.SETTINGS, "v", {**sysdash.SETTINGS.v, "ransom_suspend": False})
    assert run(evil, {"s": "NotSigned"})["suspended"] is False and suspended == [13]


# ---------------------------------------------------------------- kalıcılık: güncelleyici adları, Microsoft klasörü, okunamayan servis
def test_updater_renames_and_unreadable_services_are_quiet():
    old = {"tasks": {B + "GoogleUpdaterTaskUser158.0.7000.1{11111111-2222-3333-4444-555555555555}": "C:/g/158.0.7000.1/updater.exe"},
           "services": {"GoogleUpdaterService158.0.7000.1": "C:/g/158.0.7000.1/updater.exe", "McmSvc": ""}}
    new = {"tasks": {B + "GoogleUpdaterTaskUser159.0.8140.0{99999999-2222-3333-4444-555555555555}": "C:/g/159.0.8140.0/updater.exe"},
           "services": {"GoogleUpdaterService159.0.8140.0": "C:/g/159.0.8140.0/updater.exe", "McmSvc": "C:/Windows/System32/svchost.exe -k x"}}
    alerts, events = persist.diff(old, new)
    assert alerts == [] and all("yalnızca sürüm" in m for _, m in events)
    alerts, _ = persist.diff(new, {**new, "services": {**new["services"], "McmSvc": ""}})      # yeniden okunamadı
    assert alerts == []


def test_microsoft_task_folder_is_watched_after_a_silent_baseline():
    ms = [{"path": B + "Microsoft" + B + "Windows" + B + "Defrag" + B, "name": "ScheduledDefrag", "run": "defrag.exe -c", "ms": True}]
    evil = {"path": B + "Microsoft" + B + "Windows" + B + "Foo" + B, "name": "Updater", "run": "C:/Users/Public/u.exe", "ms": True}
    before_upgrade = {"startup": {}, "tasks": {}, "services": {}}             # eski sürümün görüntüsü: tasks_ms yok
    first = persist.snapshot([], ms, [])
    assert persist.diff(before_upgrade, first) == ([], [])                    # ilk tur: sessiz referans
    alerts, _ = persist.diff(first, persist.snapshot([], ms + [evil], []), suspicious=lambda c: "public" in c.lower())
    assert len(alerts) == 1 and alerts[0][1] == "high" and "Microsoft" in alerts[0][2]


def test_readded_persistence_entry_alerts_again(monkeypatch):
    monkeypatch.setattr(sysdash, "persist_alert", lambda ev: None)
    monkeypatch.setattr(sysdash, "NOTIFY", None)
    monkeypatch.setattr(sysdash, "SUPPRESS", {})
    mon = sysdash.Monitor()
    now = [1000.0]
    monkeypatch.setattr(sysdash.time, "time", lambda: now[0])
    key = ("persist", "startup", "hkcu run | kotu", "c:/kotu.exe")
    assert mon.add_alert_cool(key, 300, "warn", "eklendi", name="kotu")
    now[0] += 3600                                           # kullanıcı sildi, zararlı bir saat sonra geri yazdı
    assert mon.add_alert_cool(key, 300, "warn", "yeniden eklendi", name="kotu")
    assert len(mon.alerts) == 2


# ---------------------------------------------------------------- oturum açma ve USB
def ev(rid, t, eid=4625, ip="8.8.4.4", user="admin", lt=3):
    return {"rid": rid, "id": eid, "t": t, "user": user, "ip": ip, "ws": "", "lt": str(lt), "st": "0xc000006a", "sub": ""}


def test_lock_screen_typos_and_local_unlocks_are_quiet_but_rdp_reconnect_is_seen():
    c = Clock()
    w = logons.LogonWatch(clock=c)
    alerts, events = w.feed([ev(i, c.t, ip=ip) for i, ip in enumerate(["127.0.0.1", "-", "::1", "", "127.0.0.1", "-"])])
    assert alerts == []                                      # 6 yerel yazım hatası: eşik yerelde iki katı
    alerts, events = w.feed([ev(20, c.t, eid=4624, lt=7, ip="-", user="k"), ev(21, c.t, eid=4624, lt=7, ip="1.1.1.1", user="k")])
    assert len(alerts) == 1 and "1.1.1.1" in alerts[0][2] and events == []          # yerel kilit açma sayılmaz
    alerts, _ = w.feed([ev(30 + i, c.t, ip="127.0.0.1") for i in range(6)])
    assert len(alerts) == 1 and "bu bilgisayarda" in alerts[0][2]
    assert "LogonType']='7'" in logons.PS_QUERY and "EventID=4624] and EventData" in logons.PS_QUERY


def test_usb_does_not_seed_from_an_empty_keyboard_list(tmp_path):
    w = usbwatch.UsbWatch(str(tmp_path / "usb.json"))
    assert w.check({}, {}) == ([], []) and not w.seeded      # Uzak Masaüstü oturumu: klavye görünmüyor
    assert w.check({"ACPI#PNP0303": "x"}, {}) == ([], []) and w.seeded
    alerts, _ = w.check({"ACPI#PNP0303": "x", "VID_1234 PID_5678": "y"}, {})
    assert len(alerts) == 1


# ---------------------------------------------------------------- ağ izleyici: ölen işlemler ve öğrenme
def test_nettrace_prune_and_netwatch_forget_dead_pids(tmp_path):
    tr = etwnet.NetTrace()
    tr.procs = {10: [0] * 12, 11: [0] * 12, 4: [0] * 12}
    tr.rhist = {10: [1], 11: [1]}
    tr.status = "ok"
    names = {os.getpid(): "gozcu", 10: "canli.exe"}
    nw = etwnet.NetWatch(tr, str(tmp_path / "t.json"), lambda pid: names.get(pid, ""), lambda *a, **k: None, lambda *a, **k: None)
    nw.flushed = {10: (0, 0), 11: (0, 0), 4: (0, 0)}
    nw.names = {10: "canli.exe", 11: "olu.exe"}
    nw._prune_dead()
    assert set(tr.procs) == {10, 4} and set(tr.rhist) == {10} and 11 not in nw.flushed and 11 not in nw.names
    names.pop(os.getpid())                                   # işlem listesi hazır değilken kimse silinmez
    nw.flushed[12] = (0, 0)
    tr.procs[12] = [0] * 12
    nw._prune_dead()
    assert 12 in tr.procs


def test_destination_learning_never_stops(tmp_path):
    tr = etwnet.NetTrace()
    nw = etwnet.NetWatch(tr, str(tmp_path / "t.json"), lambda pid: "x", lambda *a, **k: None, lambda *a, **k: None)
    nw.dests = {"bulut.exe": {f"198.51.{i // 250}.{i % 250}" for i in range(etwnet.MAX_DESTS)}}
    nw.session_dests = {"bulut.exe": {"203.0.113.5", "203.0.113.6"}}
    nw.save()
    assert {"203.0.113.5", "203.0.113.6"} <= nw.dests["bulut.exe"] and len(nw.dests["bulut.exe"]) <= etwnet.MAX_DESTS
    assert nw.session_dests == {}


# ---------------------------------------------------------------- performans: PowerShell yerine doğrudan Windows
def test_arp_table_is_read_without_powershell(monkeypatch):
    monkeypatch.setattr(sysdash, "ps_json", lambda *a, **k: (_ for _ in ()).throw(AssertionError("PowerShell başlatıldı")))
    t = time.time()
    rows = sysdash.neighbors()
    assert time.time() - t < 1.0 and isinstance(rows, list)
    assert all(set(r) == {"ip", "mac", "state", "nic"} and r["state"] != "Unreachable" for r in rows)
    assert lanwatch._MIB_IPNET_ROW2.__dict__ and __import__("ctypes").sizeof(lanwatch._MIB_IPNET_ROW2) == 88


def test_firewall_stamp_is_cheap_and_stable():
    a = sysdash.fw_stamp()
    t = time.time()
    b = sysdash.fw_stamp()
    assert a is not None and a == b and time.time() - t < 0.2


# ---------------------------------------------------------------- kurulum klasörü ve UPnP referansı
def test_writable_by_users_tells_system_from_user_folders(tmp_path):
    assert syspath.writable_by_users(syspath.SYS32) is False
    assert syspath.writable_by_users(syspath.POWERSHELL) is False
    assert syspath.writable_by_users(str(tmp_path / "yok")) is None


def test_self_location_risk(monkeypatch):
    monkeypatch.setattr(sysdash, "FROZEN", False)
    assert sysdash.self_location_risk() is None
    monkeypatch.setattr(sysdash, "FROZEN", True)
    monkeypatch.setattr(sysdash.sys, "executable", os.path.join(syspath.SYS32, "Gozcu.exe"))
    monkeypatch.setattr(sysdash, "ADMIN", True)
    assert sysdash.self_location_risk()[0] == "ok"
    monkeypatch.setattr(sysdash.syspath, "writable_by_users", lambda p: True)
    lvl, msg = sysdash.self_location_risk()
    assert lvl == "bad" and "yönetici yetkisi kazanabilir" in msg
    monkeypatch.setattr(sysdash, "ADMIN", False)
    assert sysdash.self_location_risk()[0] == "info"
    monkeypatch.setattr(sysdash.syspath, "writable_by_users", lambda p: False)
    monkeypatch.setattr(sysdash.sys, "executable", os.path.join(os.environ["USERPROFILE"], "Downloads", "Gozcu.exe"))
    monkeypatch.setattr(sysdash, "ADMIN", True)
    assert sysdash.self_location_risk()[0] == "bad"            # kullanıcı klasörü: aynı kullanıcının programları yazabilir


def test_upnp_baseline_is_per_router(tmp_path, monkeypatch):
    inv = lanwatch.Inventory(str(tmp_path / "lan.json"))
    monkeypatch.setattr(sysdash, "LANINV", inv)
    monkeypatch.setattr(sysdash, "persist_alert", lambda ev: None)
    monkeypatch.setattr(sysdash, "NOTIFY", None)
    monkeypatch.setattr(sysdash, "SUPPRESS", {})
    mon = sysdash.Monitor()
    monkeypatch.setattr(sysdash, "MON", mon)
    m = lambda ext: {"proto": "TCP", "ext": ext, "client": "192.168.1.20", "port": ext, "desc": "", "enabled": True, "remote": "", "lease": 0}  # noqa: E731
    state = {"router": "192.168.1.1", "maps": [m(80)]}
    monkeypatch.setattr(sysdash.lanwatch, "upnp_mappings", lambda **k: {"router": state["router"], "mappings": state["maps"], "error": ""})
    monkeypatch.setattr(sysdash.CACHE["gateways"], "get", lambda force=False: ([{"ip": state["router"]}], ""))
    sysdash._upnp_check()
    assert not mon.alerts                                    # ilk görülen yönlendirici: referans
    state["maps"] = [m(80), m(8080)]
    sysdash._upnp_check()
    assert len(mon.alerts) == 1 and "8080" in mon.alerts[0]["msg"]
    state.update(router="10.0.0.1", maps=[m(3074), m(3075)])     # başka ağ, başka yönlendirici
    sysdash._upnp_check()
    assert len(mon.alerts) == 1                              # oradaki mevcut kayıtlar "yeni" değil
    assert lanwatch.Inventory(inv.path).upnp["router"].startswith("10.0.0.1|")
    state.update(router="192.168.1.1", maps=[m(80), m(8080), m(9000)])   # eski ağa dönüş: aradaki yeni kayıt
    sysdash._upnp_check()
    assert len(mon.alerts) == 2 and "9000" in mon.alerts[-1]["msg"]       # sessizce kabul edilmez


# ---------------------------------------------------------------- "zaten çalışan Gözcü" taklit edilemez
def test_own_instance_requires_same_user_and_program():
    import psutil
    me = psutil.Process().username()
    assert sysdash._own_instance((1, "python.exe", me))                       # betik modunda çalışan Gözcü
    assert not sysdash._own_instance((1, "python.exe", "BASKA-PC\\kullanici2"))   # başka bir hesap
    assert not sysdash._own_instance((1, "", ""))                             # okunamayan süreç
    assert not sysdash._own_instance((1, "kotu.exe", me))
    assert not sysdash._own_instance(None)


def test_find_running_ignores_impostor_listener(monkeypatch):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Fake(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"app": "gozcu"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        mon = sysdash.Monitor()
        monkeypatch.setattr(sysdash, "MON", mon)
        monkeypatch.setattr(sysdash, "persist_alert", lambda ev: None)
        monkeypatch.setattr(sysdash, "NOTIFY", None)
        monkeypatch.setattr(sysdash, "SUPPRESS", {})
        monkeypatch.setattr(sysdash, "PORT", port)
        monkeypatch.setattr(sysdash, "_listener_owner", lambda p: (4242, "python.exe", "BASKA-PC\\kullanici2"))
        assert sysdash.find_running() is None                                 # başka hesabın dinleyicisi Gözcü sayılmaz
        assert len(mon.alerts) == 1 and str(port) in mon.alerts[0]["msg"] and "PIN" in mon.alerts[0]["msg"]
        me = __import__("psutil").Process().username()
        monkeypatch.setattr(sysdash, "_listener_owner", lambda p: (4242, "python.exe", me))
        assert sysdash.find_running() == port                                 # kendi Gözcü'müz
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- küçük sertleştirmeler
def test_auto_suspend_checks_identity_and_owner():
    import psutil
    p = psutil.Process()
    ok = {"pid": p.pid, "name": p.name(), "created": p.create_time()}
    assert sysdash._auto_suspend_refusal(p, ok) == ""
    assert "PID" in sysdash._auto_suspend_refusal(p, {**ok, "created": ok["created"] - 50})   # numara başka işleme geçmiş
    assert sysdash._auto_suspend_refusal(p, {**ok, "created": 0})                            # kimlik bilinmiyor
    assert sysdash._auto_suspend_refusal(p, {**ok, "name": "baska.exe"})


def test_fw_changes_file_accepts_only_known_records(tmp_path, monkeypatch):
    f = tmp_path / "fw_changes.json"
    f.write_text(json.dumps([
        {"name": "Kural A", "dir": "in", "action": "block", "remote": "", "t": 1},
        {"name": "Kural B", "dir": "in", "action": "<img src=x onerror=alert(1)>", "remote": "", "t": 1},
        {"name": 5, "dir": "in", "action": "block"}, "metin", {"name": "Kural C", "dir": "yan", "action": "scope"},
    ]), encoding="utf-8")
    monkeypatch.setattr(sysdash, "FWCHG_FILE", str(f))
    monkeypatch.setattr(sysdash, "GOZCU_CHANGES", {})
    sysdash._fwchg_load()
    assert list(sysdash.GOZCU_CHANGES) == [("kural a", "in")]


def test_firewall_backup_delete_needs_admin(monkeypatch):
    monkeypatch.setattr(sysdash, "ADMIN", False)
    with pytest.raises(PermissionError):
        sysdash.post_fwbackup_delete({"name": "fw-20260101-000000-elle.wfw"})


def test_system_paths_do_not_come_from_environment():
    import hostsfile
    assert os.path.normcase(hostsfile.PATH).startswith(os.path.normcase(syspath.SYS32))
    assert all(not p.lower().startswith("c:\\sahte") for _, _, p in sysdash.cleanup_targets())


# ---------------------------------------------------------------- yalnızca bağlı ağın profilindeki kurallar sayılır
def _fw_rule(name, pfmask, action="allow", raddr="*"):
    return {"name": name, "app": r"C:\Windows\system32\svchost.exe", "svc": "", "proto": "TCP", "lport": "135",
            "rport": "*", "laddr": "*", "raddr": raddr, "dir": "in", "action": action, "enabled": True,
            "profiles": "", "pfmask": pfmask, "group": "", "sysdash": False}


def test_domain_only_rule_does_not_open_port_off_domain(monkeypatch):
    exe = r"c:\windows\system32\svchost.exe"
    fw = [_fw_rule("Uzaktan Yardım (DCOM-Gelen)", 1)]                      # yalnızca Etki alanı profili
    assert sysdash.fw_classify(fw, "TCP", 135, exe, mask=2 | 4)[0] == "default"   # ev ağı (Özel) + Genel
    assert sysdash.fw_classify(fw, "TCP", 135, exe, mask=1)[0] == "allowed"       # etki alanına bağlıyken açık
    fw = [_fw_rule("Açık kural", 7), _fw_rule("Genel engel", 4, action="block")]
    assert sysdash.fw_classify(fw, "TCP", 135, exe, mask=2)[0] == "allowed"       # engel kuralı başka profilde
    assert sysdash.fw_classify(fw, "TCP", 135, exe, mask=6)[0] == "blocked"
    monkeypatch.setattr(sysdash.CACHE["net_profiles"], "v", [{"cat": "Private"}, {"cat": "Public"}])
    assert sysdash.active_profile_mask() == 6
    monkeypatch.setattr(sysdash.CACHE["net_profiles"], "v", None)
    assert sysdash.active_profile_mask() == 7                              # bilinmiyor: bütün kurallar sayılır


# ---------------------------------------------------------------- tarayıcının boş parola denetimi saldırı sayılmaz
def test_browser_blank_password_probe_is_listed_but_not_alerted():
    chrome = os.path.join(syspath.PROGRAMFILES, r"Google\Chrome\Application\chrome.exe")
    c = Clock()
    w = logons.LogonWatch(clock=c)

    def probe(i, **k):
        return {**ev(i, c.t, ip="-", user="kullanici", lt=2), "sub": "0xc000006a", "proc": chrome, **k}
    alerts, _ = w.feed([probe(i) for i in range(25)])
    s = w.summary()
    assert alerts == [] and s["fails_24h"] == 0 and s["probes_24h"] == 25 and s["sources"] == 0
    assert s["fails"][0]["probe"] == "Chrome" and len(s["fails"]) == 25           # listede görünür kalır
    # benzer ama farklı olanlar sayılır: başka yerdeki chrome.exe, ağdan, farklı neden, farklı oturum türü
    fake = [probe(100 + i, proc=r"C:\Users\kullanici\AppData\Local\Temp\chrome.exe") for i in range(10)]
    alerts, _ = w.feed(fake)
    assert len(alerts) == 1 and w.summary()["fails_24h"] == 10
    assert logons._probe(probe(1, ip="192.168.1.20")) == ""
    assert logons._probe(probe(1, sub="0xc0000064")) == ""
    assert logons._probe(probe(1, lt="3")) == ""
    assert logons._probe(probe(1, proc=chrome.upper())) == "Chrome"


def test_rule_limited_to_internal_interface_is_not_open():
    exe = r"c:\windows\system32\svchost.exe"
    wsl = {**_fw_rule("HNS Container Networking - DNS (UDP-In)", 7), "proto": "UDP", "lport": "53", "app": "",
           "ifaces": ["vEthernet (WSL (Hyper-V firewall))"]}
    out = frozenset({"ethernet"})
    st, names = sysdash.fw_classify([wsl], "UDP", 53, exe, mask=6, outside=out)
    assert st == "restricted" and "yalnızca arayüz: vEthernet" in names[0]
    assert sysdash.fw_classify([{**wsl, "ifaces": ["Ethernet"]}], "UDP", 53, exe, mask=6, outside=out)[0] == "allowed"
    assert sysdash.fw_classify([wsl], "UDP", 53, exe, mask=6, outside=None)[0] == "allowed"   # ağ geçidi bilinmiyor
    # yalnızca iç arayüzdeki engel kuralı, dışarıya açık bir izin kuralını kapatmaz
    allow = {**wsl, "name": "Açık", "ifaces": []}
    block = {**wsl, "name": "Engel", "action": "block"}
    assert sysdash.fw_classify([allow, block], "UDP", 53, exe, mask=6, outside=out)[0] == "allowed"
    assert sysdash.fw_classify([allow, {**block, "ifaces": ["Ethernet"]}], "UDP", 53, exe, mask=6, outside=out)[0] == "blocked"


def test_only_real_package_folders_count_as_store_apps():
    pf = syspath.PROGRAMFILES
    assert sysdash.is_packaged(os.path.join(pf, r"WindowsApps\Uygulama_1.0_x64__abc\uygulama.exe"))
    assert sysdash.is_packaged(os.path.join(syspath.WINDIR, r"SystemApps\Paket_cw5n1h2txyewy\a.exe"))
    for p in (r"C:\Users\kullanici\AppData\Local\Microsoft\WindowsApps\kotu.exe", r"D:\WindowsApps\kotu.exe",
              os.path.join(pf, r"WindowsAppsX\kotu.exe"), os.path.join(pf, r"WindowsApps\..\Kotu\kotu.exe"), "", None):
        assert not sysdash.is_packaged(p)
    p = {"pid": 1, "exe": os.path.join(pf, r"WindowsApps\Uygulama\uygulama.exe"), "flags": [], "created": 0}
    sysdash.SIG[p["exe"].lower()] = {"s": "Package", "n": "Mağaza paketi"}
    try:
        assert sysdash.risk_of(p, {"pub": 1})[0] == 0
    finally:
        sysdash.SIG.pop(p["exe"].lower(), None)
    # imzayı önbelleğe yazan her yol (imza işçisi, işlem ayrıntısı) paketi aynı biçimde kaydeder
    assert sysdash._sig_entry(p["exe"], "NotSigned", "") == {"s": "Package", "n": "Mağaza paketi"}
    assert sysdash._sig_entry(p["exe"], "HashMismatch", "x")["s"] == "HashMismatch"
    assert sysdash._sig_entry(r"C:\Users\kullanici\AppData\Local\Microsoft\WindowsApps\kotu.exe", "NotSigned", "")["s"] == "NotSigned"
