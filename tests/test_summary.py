"""Günlük Telegram özeti: metin ve zamanlama."""
import time

import settings
import summary

NOW = time.mktime((2026, 12, 2, 21, 5, 0, 0, 0, -1))


def alert(mins_ago, level, cat, name, msg):
    return {"t": NOW - mins_ago * 60, "level": level, "cat": cat, "name": name, "msg": msg}


ALERTS = [
    alert(30, "high", "persist", "upd", "Yeni başlangıç öğesi eklendi: HKCU Run | upd"),
    alert(90, "warn", "newprog", "arac.exe", "İlk kez internete çıkan program: arac.exe"),
    alert(120, "warn", "newprog", "arac.exe", "arac.exe yeni bir adrese bağlandı"),
    alert(200, "warn", "lan", "", "Yerel ağda yeni cihaz göründü"),
    alert(60 * 30, "high", "masq", "eski.exe", "24 saatten eski uyarı sayılmaz"),
]


def test_quiet_day():
    text = summary.build(NOW, "BILGISAYAR", "0.6.0")
    assert "Gözcü günlük özet · BILGISAYAR" in text and "✅ Uyarı yok." in text
    assert "kayda değer değişiklik yok" in text and "Gözcü v0.6.0" in text
    assert "Ağ" not in text and "CPU" not in text            # veri yoksa bölüm de yok


def test_full_summary():
    text = summary.build(
        NOW, "BILGISAYAR", "0.6.0", alerts=ALERTS,
        traffic={"days": [{"date": "2026-12-02", "tx": 5 * 1024 ** 2, "rx": 3 * 1024 ** 3}],
                 "procs": [{"name": "tarayici.exe", "tx": 4 * 1024 ** 2, "rx": 2 * 1024 ** 3},
                           {"name": "sessiz.exe", "tx": 0, "rx": 0}, {"name": "oyun.exe", "tx": 1024 ** 2, "rx": 1024 ** 3}]},
        res={"cpu": [10.0, 30.0], "cpu_max": [40.0, 97.0], "mem": [50.0, 70.0]},
        disks=[{"mount": "C:\\", "pct": 93.0, "free": 20 * 1024 ** 3}, {"mount": "D:\\", "pct": 40.0, "free": 1}],
        uptime=3 * 86400 + 2 * 3600)
    assert "Uyarılar: 4  (🔴 1 yüksek · 🟠 3 orta)" in text
    assert "24 saatten eski" not in text and "🔴 20:35 Yeni başlangıç öğesi" in text
    assert "En çok uyarı üreten: arac.exe (2)" in text
    assert "2 ilk kez internete çıkan program" in text and "1 yerel ağda yeni cihaz" in text and "1 yeni başlangıç" in text
    assert "CPU ortalama %20 · en yüksek %97 · bellek ortalama %60" in text
    assert "Dolmak üzere: C:\\ %93" in text and "D:\\" not in text
    assert "↓ 3.0 GB · ↑ 5.0 MB" in text
    assert text.index("tarayici.exe") < text.index("oyun.exe") and "sessiz.exe" not in text
    assert "açılıştan beri 3 gün 2 sa" in text
    assert len(text) <= summary.MAX_LEN


def test_text_is_capped_for_telegram():
    many = [alert(i, "high", "masq", f"p{i}.exe", "x" * 400) for i in range(1, 200)]
    assert len(summary.build(NOW, "B", "1", alerts=many)) <= summary.MAX_LEN


def test_due_once_per_day_after_the_chosen_hour():
    day = time.strftime("%Y-%m-%d", time.localtime(NOW))
    assert summary.due(21, NOW, "") and summary.due(9, NOW, "2026-12-01")       # geç açılan bilgisayar: aynı gün gönderilir
    assert not summary.due(22, NOW, "")                                          # saati gelmedi
    assert not summary.due(21, NOW, day)                                         # bugün gönderildi
    assert not summary.due(-1, NOW, "") and not summary.due(None, NOW, "")       # kapalı


def test_summary_hour_setting_is_clamped_and_off_by_default():
    assert settings.clean({})["summary_hour"] == -1
    assert settings.clean({"summary_hour": 21})["summary_hour"] == 21
    assert settings.clean({"summary_hour": 99})["summary_hour"] == 23
    assert settings.clean({"summary_hour": -5})["summary_hour"] == -1
