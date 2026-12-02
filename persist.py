"""
Gözcü - kalıcılık izleme.

Zararlı yazılımlar yeniden başlatmadan sonra da çalışabilmek için kendilerini başlangıç öğesi, zamanlanmış görev
ya da servis olarak kaydeder. Bu modül o üç listenin anlık görüntüsünü alır ve bir öncekiyle karşılaştırır:
yeni eklenen ya da komutu değişen kayıt uyarı, silinen ya da yalnızca sürümü değişen kayıt bilgi olayı üretir.
Görüntü diske yazıldığından Gözcü kapalıyken yapılan değişiklikler de bir sonraki açılışta bildirilir.

Buradaki işlevler sisteme dokunmaz; listeleri sysdash.py toplar.
"""
import re

LABELS = {"startup": "başlangıç öğesi", "tasks": "zamanlanmış görev", "services": "servis"}
_VER_RE = re.compile(r"\d+(?:[._]\d+)+")
# Kullanıcı başına servisler her oturumda yeni bir sonekle oluşur (CDPUserSvc_1a2b3c): sonek yok sayılır
_USER_SVC_RE = re.compile(r"_[0-9a-f]{4,8}$")
ONESHOT = ("RunOnce",)        # tek seferlik çalışır (kurulum programları kullanır); kalıcılık değildir


def norm(value):
    """Karşılaştırma için: sürüm numaraları '#' olur, böylece güncellemeler 'komut değişti' sayılmaz."""
    return _VER_RE.sub("#", str(value or "").lower())


def snapshot(startup=None, tasks=None, services=None, ignore_tasks=()):
    """Listelerden karşılaştırılabilir görüntü üretir. None verilen liste (okunamadı) görüntüye hiç girmez."""
    snap = {}
    if startup is not None:
        snap["startup"] = {f'{i["source"]} | {i["name"]}': str(i.get("cmd") or "") for i in startup}
    if tasks is not None:
        ign = {t.lower() for t in ignore_tasks}
        snap["tasks"] = {f'{t.get("path") or ""}{t.get("name") or ""}': str(t.get("run") or "") for t in tasks
                         if not t.get("ms") and f'{t.get("path") or ""}{t.get("name") or ""}'.lower() not in ign}
    if services is not None:
        snap["services"] = {_USER_SVC_RE.sub("_*", str(s.get("name") or "")): str(s.get("bin") or "") for s in services}
    return snap


def _short(name):
    """Uyarının susturma anahtarı olarak kullanılacak kısa ad."""
    return name.split(" | ")[-1].split("\\")[-1] or name


def diff(prev, cur, suspicious=lambda cmd: False, closed=False):
    """-> (uyarılar, olaylar)
    uyarılar: [(anahtar, düzey, ileti, ad)]   olaylar: [(düzey, ileti)]
    `prev` ya da `cur` içinde bulunmayan kategori (o turda okunamamış) karşılaştırılmaz.
    """
    alerts, events = [], []
    when = " (Gözcü kapalıyken)" if closed else ""
    for cat, label in LABELS.items():
        if cat not in prev or cat not in cur:
            continue
        b, c = prev[cat], cur[cat]
        if b and not c:                      # liste bir anda boşaldıysa okuma hatasıdır, "hepsi silindi" değildir
            continue
        for key in sorted(c.keys() - b.keys()):
            cmd = c[key]
            sus = suspicious(cmd)
            if cat == "startup" and key.split(" | ")[0].endswith(ONESHOT) and not sus:
                events.append(("info", f"Tek seferlik başlangıç kaydı eklendi{when}: {key} → {cmd[:200]}"))
                continue
            what = "eklendi ya da etkinleştirildi" if cat == "tasks" else "eklendi"
            alerts.append((("persist", cat, key, norm(cmd)), "high" if sus else "warn",
                           f"Yeni {label} {what}{when}: {key} → {cmd[:300] or '(komut yok)'}"
                           + (" — şüpheli konum ya da komut" if sus else "")
                           + ". Siz kurmadıysanız inceleyin; Windows her açılışta bunu çalıştırır.", _short(key)))
        for key in sorted(b.keys() - c.keys()):
            events.append(("info", f"{label.capitalize()} kaldırıldı{when}: {key}"))
        for key in sorted(c.keys() & b.keys()):
            old, new = b[key], c[key]
            if old == new:
                continue
            if norm(old) == norm(new):
                events.append(("info", f"{label.capitalize()} güncellendi (yalnızca sürüm){when}: {key}"))
                continue
            sus = suspicious(new)
            alerts.append((("persist", cat, key, norm(new)), "high" if sus else "warn",
                           f"{label.capitalize()} komutu değişti{when}: {key}: {old[:200] or '(boş)'} → {new[:200] or '(boş)'}"
                           + (" — şüpheli konum ya da komut" if sus else ""), _short(key)))
    return alerts, events
