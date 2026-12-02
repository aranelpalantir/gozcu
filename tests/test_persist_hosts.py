"""Kalıcılık izleme ve hosts dosyası mantığı."""
import pytest

import hostsfile
import persist

STARTUP = [{"source": "HKCU Run", "name": "OneDrive", "cmd": r'"C:\Program Files\OneDrive\OneDrive.exe" /background', "enabled": True}]
TASKS = [{"path": "\\", "name": "Yedekle", "run": r"C:\Araclar\yedek.exe", "ms": False},
         {"path": "\\Microsoft\\Windows\\Defrag\\", "name": "ScheduledDefrag", "run": "defrag.exe -c", "ms": True},
         {"path": "\\", "name": "Gozcu", "run": r"C:\Gozcu.exe --no-browser", "ms": False}]
SERVICES = [{"name": "Spooler", "bin": r"C:\Windows\System32\spoolsv.exe"},
            {"name": "CDPUserSvc_1a2b3c", "bin": r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup"}]


def snap(startup=STARTUP, tasks=TASKS, services=SERVICES):
    return persist.snapshot(startup, tasks, services, ignore_tasks=("\\Gozcu",))


def sus(cmd):
    return "\\temp\\" in cmd.lower()


def test_snapshot_skips_microsoft_and_own_task_and_user_service_suffix():
    s = snap()
    assert list(s["tasks"]) == ["\\Yedekle"]
    assert "CDPUserSvc_*" in s["services"] and "Spooler" in s["services"]
    assert persist.snapshot(STARTUP, None, None).keys() == {"startup"}       # okunamayan listeler görüntüye girmez


def test_no_change_no_noise():
    assert persist.diff(snap(), snap()) == ([], [])
    other_logon = [SERVICES[0], {"name": "CDPUserSvc_9f8e7d", "bin": SERVICES[1]["bin"]}]
    assert persist.diff(snap(), snap(services=other_logon)) == ([], [])       # yeni oturum, yeni sonek


def test_new_entries_raise_alerts_with_levels():
    cur = snap(startup=STARTUP + [{"source": "HKCU Run", "name": "upd", "cmd": r"C:\Users\x\AppData\Local\Temp\u.exe"}],
               tasks=TASKS + [{"path": "\\", "name": "Yeni", "run": r"C:\Program Files\App\app.exe", "ms": False}],
               services=SERVICES + [{"name": "YeniSvc", "bin": r"C:\Program Files\App\svc.exe"}])
    alerts, events = persist.diff(snap(), cur, sus, closed=True)
    assert events == []
    by_name = {name: (key, lvl, msg) for key, lvl, msg, name in alerts}
    assert set(by_name) == {"upd", "Yeni", "YeniSvc"}
    assert by_name["upd"][1] == "high" and by_name["Yeni"][1] == "warn" and by_name["YeniSvc"][1] == "warn"
    assert all(key[0] == "persist" for key, _, _ in by_name.values())
    assert all("Gözcü kapalıyken" in msg for _, _, msg in by_name.values())
    assert "etkinleştirildi" in by_name["Yeni"][2]


def test_runonce_is_event_unless_suspicious():
    once = {"source": "HKLM RunOnce", "name": "kurulum", "cmd": r"C:\Program Files\App\finish.exe"}
    alerts, events = persist.diff(snap(), snap(startup=STARTUP + [once]), sus)
    assert alerts == [] and len(events) == 1 and "Tek seferlik" in events[0][1]
    bad = {**once, "cmd": r"C:\Windows\Temp\x.exe"}
    alerts, _ = persist.diff(snap(), snap(startup=STARTUP + [bad]), sus)
    assert [a[1] for a in alerts] == ["high"]


def test_version_only_change_is_event_command_change_is_alert():
    v1 = [{"path": "\\", "name": "Upd", "run": r"C:\Program Files\App\1.2.3\upd.exe", "ms": False}]
    v2 = [{"path": "\\", "name": "Upd", "run": r"C:\Program Files\App\1.3.0\upd.exe", "ms": False}]
    evil = [{"path": "\\", "name": "Upd", "run": r"C:\Users\Public\evil.exe", "ms": False}]
    alerts, events = persist.diff(snap(tasks=v1), snap(tasks=v2))
    assert alerts == [] and "yalnızca sürüm" in events[0][1]
    alerts, events = persist.diff(snap(tasks=v1), snap(tasks=evil))
    assert len(alerts) == 1 and "komutu değişti" in alerts[0][2] and events == []


def test_removed_is_event_and_failed_read_is_ignored():
    alerts, events = persist.diff(snap(), snap(tasks=[]))
    assert alerts == [] and events == []                        # liste bir anda boşaldı: okuma hatası say
    alerts, events = persist.diff(snap(), snap(startup=[]) | {"tasks": {}})
    assert alerts == [] and events == []
    two = TASKS + [{"path": "\\", "name": "Eski", "run": "x.exe", "ms": False}]
    alerts, events = persist.diff(snap(tasks=two), snap())
    assert alerts == [] and len(events) == 1 and "kaldırıldı" in events[0][1]
    partial = persist.snapshot(STARTUP, None, SERVICES)          # görevler okunamadı
    assert persist.diff(snap(), partial) == ([], [])


# ---- hosts
HOSTS = ("# Copyright (c) Microsoft\r\n"
         "127.0.0.1 localhost\r\n"
         "192.168.65.2 host.docker.internal gateway.docker.internal\r\n"
         "0.0.0.0 reklam.example\r\n"
         "8.8.4.4 banka.example   # kim ekledi?\r\n"
         "127.0.0.1 update.kaspersky.com\r\n"
         "bozuk satır\r\n")


@pytest.mark.parametrize("raw,want", [
    ("Ornek.COM", "ornek.com"), ("https://www.ornek.com/yol?x=1", "www.ornek.com"), ("ornek.com:8443", "ornek.com"),
    ("ornek.com.", "ornek.com"), ("türkçe.com", "xn--trke-2oa7j.com"), ("_dmarc.ornek.com", "_dmarc.ornek.com"),
    ("", ""), ("localhost", ""), ("8.8.8.8", ""), ("a b.com", ""), ("-kotu.com", ""), ("ornek..com", ""), ("x" * 64 + ".com", ""),
])
def test_normalize_domain(raw, want):
    assert hostsfile.normalize_domain(raw) == want


def test_refuse_windows_domains():
    assert hostsfile.refuse_reason("telemetry.microsoft.com") and hostsfile.refuse_reason("windowsupdate.com")
    assert hostsfile.refuse_reason("ornek.com") == "" and hostsfile.refuse_reason("notmicrosoft.com") == ""


def test_parse_and_classify():
    ents = hostsfile.parse(HOSTS)
    assert [e["names"][0] for e in ents] == ["localhost", "host.docker.internal", "reklam.example", "banka.example",
                                             "update.kaspersky.com"]
    levels = [hostsfile.classify(e)[0] for e in ents]
    assert levels == ["ok", "ok", "block", "warn", "bad"]
    assert not any(e["gozcu"] for e in ents)
    tailscale = hostsfile.parse("100.101.102.103 makine.tailnet.example")[0]
    assert hostsfile.classify(tailscale)[0] == "ok"              # Tailscale adresi internet yönlendirmesi sayılmaz
    assert hostsfile.foreign_keys(ents) >= {"8.8.4.4 banka.example", "192.168.65.2 gateway.docker.internal"}


def test_block_and_unblock_touch_only_tagged_lines():
    t = hostsfile.add_block(HOSTS, "izle.example")
    assert t.startswith(HOSTS.rstrip("\r\n")) and t.endswith("\r\n")
    assert t.count("izle.example # Gozcu") == 2 and "0.0.0.0 izle.example" in t and ":: izle.example" in t
    assert hostsfile.blocked_domains(hostsfile.parse(t)) == ["izle.example"]
    assert hostsfile.add_block(t, "izle.example") == t                       # ikinci kez eklenmez
    assert hostsfile.foreign_keys(hostsfile.parse(t)) == hostsfile.foreign_keys(hostsfile.parse(HOSTS))
    # kullanıcının kendi "reklam.example" satırı Gözcü'ye ait değildir: kaldırma ona dokunmaz
    assert hostsfile.remove_block(t, "reklam.example") == t
    assert hostsfile.remove_block(t, "izle.example") == HOSTS


def test_disable_and_reenable_foreign_line():
    raw = "8.8.4.4 banka.example   # kim ekledi?"
    off = hostsfile.set_line_off(HOSTS, raw, True)
    e = [x for x in hostsfile.parse(off) if x["names"] == ["banka.example"]][0]
    assert e["off"] and hostsfile.classify(e)[0] == "off"
    assert "8.8.4.4 banka.example" not in hostsfile.foreign_keys(hostsfile.parse(off))
    assert hostsfile.set_line_off(off, e["raw"], False) == HOSTS
    assert hostsfile.set_line_off(HOSTS, "yok böyle satır", True) is None
    assert hostsfile.set_line_off(HOSTS, raw, False) is None                  # zaten etkin


def test_read_write_keeps_encoding_and_newlines(tmp_path):
    p = tmp_path / "hosts"
    p.write_bytes(b"\xef\xbb\xbf" + HOSTS.encode("utf-8"))
    text, enc, nl = hostsfile.read(str(p))
    assert text == HOSTS and enc == "utf-8-sig" and nl == "\r\n"
    hostsfile.write(hostsfile.add_block(text, "izle.example", nl), enc, str(p))
    raw = p.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and raw.count(b"\r\n") == HOSTS.count("\r\n") + 2 and b"\n\n" not in raw
    unix = tmp_path / "hosts2"
    unix.write_bytes(b"127.0.0.1 localhost\n")
    text, enc, nl = hostsfile.read(str(unix))
    assert nl == "\n" and hostsfile.add_block(text, "a.example", nl).count("\r") == 0
    assert hostsfile.read(str(tmp_path / "yok")) == ("", "utf-8", "\r\n")
