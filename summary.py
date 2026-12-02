"""
Gözcü - günlük özet (Telegram).

Günde bir kez, kullanıcının seçtiği saatte tek mesaj: son 24 saatin uyarıları, kaynak kullanımı, ağ trafiği ve
"sistemde ne değişti" (yeni program, yeni cihaz, kalıcılık kaydı, güvenlik duvarı kuralı...). Bilgisayar o saatte
kapalıysa özet aynı gün Gözcü açıldığında gönderilir. Buradaki işlevler yalnızca metni üretir; veriyi sysdash.py verir.
"""
import time
from collections import Counter

# uyarı türü -> özetteki adı (yalnızca "ne değişti" bölümünde sayılanlar)
CHANGES = [("newprog", "ilk kez internete çıkan program"), ("lan", "yerel ağda yeni cihaz"),
           ("persist", "yeni başlangıç / görev / servis kaydı"), ("hosts", "hosts dosyası değişikliği"),
           ("listen", "dışa açık yeni port"), ("fwrule", "yeni gelen izin kuralı"), ("fwrm", "silinen engel kuralı"),
           ("fwprof", "güvenlik duvarı profil değişikliği"), ("newcc", "yeni ülke"),
           ("arp", "ağ geçidi taklidi şüphesi"), ("upnp", "yönlendiricide internete açılan port"),
           ("ransom", "fidye yazılımı şüphesi"), ("rootca", "yeni kök sertifika"), ("logon", "oturum açma uyarısı"),
           ("usb", "yeni klavye"),
           ("pin", "yanlış PIN denemesi")]
MAX_LEN = 3500


def fmt_bytes(n):
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def fmt_dur(secs):
    secs = int(max(0, secs))
    d, h, m = secs // 86400, secs % 86400 // 3600, secs % 3600 // 60
    return f"{d} gün {h} sa" if d else f"{h} sa {m} dk" if h else f"{m} dk"


def due(hour, now, last_day):
    """Özet şimdi gönderilmeli mi? `hour` 0-23 (kapalıysa -1), `last_day` en son gönderilen günün 'YYYY-AA-GG'si."""
    if hour is None or hour < 0:
        return False
    t = time.localtime(now)
    return t.tm_hour >= hour and time.strftime("%Y-%m-%d", t) != last_day


def build(now, host, version, alerts=(), traffic=None, res=None, disks=(), uptime=None, hours=24):
    """Özet metnini üretir.
    alerts  : [{"t", "level", "msg", "name", "cat"}]  (hepsi verilebilir; son `hours` saat süzülür)
    traffic : {"days": [{"date", "tx", "rx"}], "procs": [{"name", "tx", "rx"}]} ya da None (ağ izleme kapalı)
    res     : {"cpu": [...], "cpu_max": [...], "mem": [...]} dakikalık değerler ya da None
    disks   : [{"mount", "pct", "free"}]
    """
    lo = now - hours * 3600
    rows = [a for a in alerts if (a.get("t") or 0) >= lo]
    high = [a for a in rows if a.get("level") == "high"]
    warn = [a for a in rows if a.get("level") == "warn"]
    out = [f"📋 Gözcü günlük özet · {host}", time.strftime("%d.%m.%Y %H:%M", time.localtime(now)) + f" · son {hours} saat", ""]

    if not rows:
        out.append("✅ Uyarı yok.")
    else:
        out.append(f"⚠️ Uyarılar: {len(rows)}  (🔴 {len(high)} yüksek · 🟠 {len(warn)} orta)")
        for a in sorted(high, key=lambda a: -(a.get("t") or 0))[:3]:
            out.append("  🔴 " + time.strftime("%H:%M", time.localtime(a.get("t") or now)) + " " + str(a.get("msg") or "")[:160])
        who = Counter(str(a.get("name")) for a in rows if a.get("name"))
        if who:
            out.append("  En çok uyarı üreten: " + ", ".join(f"{n} ({c})" for n, c in who.most_common(3)))

    cats = Counter(a.get("cat") for a in rows)
    changed = [f"{cats[c]} {label}" for c, label in CHANGES if cats.get(c)]
    out += ["", "🔎 Değişiklikler: " + ("; ".join(changed) if changed else "kayda değer değişiklik yok")]

    if res and res.get("cpu"):
        cpu, mem = res["cpu"], res.get("mem") or [0]
        peak = max(res.get("cpu_max") or cpu)
        out += ["", f"🖥 CPU ortalama %{sum(cpu) / len(cpu):.0f} · en yüksek %{peak:.0f} · bellek ortalama %{sum(mem) / len(mem):.0f}"]
    full = [d for d in disks if (d.get("pct") or 0) >= 85]
    if full:
        out.append("💽 Dolmak üzere: " + ", ".join(f'{d["mount"]} %{d["pct"]:.0f} ({fmt_bytes(d.get("free"))} boş)' for d in full))

    if traffic and traffic.get("days"):
        rx, tx = sum(d.get("rx", 0) for d in traffic["days"]), sum(d.get("tx", 0) for d in traffic["days"])
        n = len(traffic["days"])
        out += ["", f"🌐 Ağ ({'bugün' if n == 1 else f'son {n} gün'}): ↓ {fmt_bytes(rx)} · ↑ {fmt_bytes(tx)}"]
        top = sorted(traffic.get("procs") or [], key=lambda p: -(p.get("tx", 0) + p.get("rx", 0)))[:5]
        for p in top:
            if p.get("tx", 0) + p.get("rx", 0) > 0:
                out.append(f'  {str(p.get("name"))[:40]}: ↓ {fmt_bytes(p.get("rx"))} · ↑ {fmt_bytes(p.get("tx"))}')

    tail = f"Gözcü v{version}" + (f" · açılıştan beri {fmt_dur(uptime)}" if uptime is not None else "")
    out += ["", tail]
    return "\n".join(out)[:MAX_LEN]
