"""
Gözcü - kalıcılık izleme.

Zararlı yazılımlar yeniden başlatmadan sonra da çalışabilmek için kendilerini başlangıç öğesi, zamanlanmış görev
ya da servis olarak kaydeder. Bu modül o üç listenin anlık görüntüsünü alır ve bir öncekiyle karşılaştırır:
yeni eklenen ya da komutu değişen kayıt uyarı, silinen ya da yalnızca sürümü değişen kayıt bilgi olayı üretir.
Görüntü diske yazıldığından Gözcü kapalıyken yapılan değişiklikler de bir sonraki açılışta bildirilir.

Buradaki işlevler sisteme dokunmaz; listeleri sysdash.py toplar.
"""
import re

LABELS = {"startup": "başlangıç öğesi", "tasks": "zamanlanmış görev", "tasks_ms": "zamanlanmış görev (Microsoft klasörü)",
          "services": "servis", "ifeo": "program yönlendirmesi", "appinit": "her programa yüklenen DLL",
          "wmi": "WMI olay aboneliği", "defex": "Defender dışlaması", "defrt": "kapatılmış Defender koruması"}
# stealth.py'nin kategorileri: olağan hâlleri boş listedir, okunamayan kategori görüntüye zaten girmez
EMPTY_OK = {"ifeo", "appinit", "wmi", "defex", "defrt"}
_TAIL = {
    "tasks_ms": " Bu görev Windows'un kendi görev klasöründe (\\Microsoft\\…): Windows güncellemesi eklemiş olabilir, "
                "ama zararlı yazılımlar da gizlenmek için burayı kullanır.",
    "ifeo": " Bu kayıt, adı geçen program açıldığında ya da kapandığında başka bir programı çalıştırır. Hata ayıklama araçları "
            "ve Process Explorer kullanabilir; siz ayarlamadıysanız inceleyin.",
    "appinit": " Bu DLL başka programların içine yüklenir; siz kurmadıysanız inceleyin.",
    "wmi": " WMI abonelikleri başlangıç listelerinde görünmez ve bir olay olduğunda komut ya da betik çalıştırır. Yönetim "
           "yazılımları kullanabilir; siz kurmadıysanız inceleyin.",
    "defex": " Microsoft Defender burayı artık taramaz. Siz ya da kurduğunuz bir program eklemediyse Windows Güvenliği'nden kaldırın.",
    "defrt": " Siz kapatmadıysanız ya da başka bir antivirüs kurmadıysanız Windows Güvenliği'nden hemen açın.",
}
_TAIL_DEFAULT = " Siz kurmadıysanız inceleyin; Windows her açılışta bunu çalıştırır."
_GUID_RE = re.compile(r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}")
_SID_RE = re.compile(r"s-1-5-21(?:-\d+){3,5}")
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
        # \Microsoft\ altındaki görevler de izlenir: yönetici yetkili zararlılar çoğu zaman oraya gizlenir.
        # Ayrı kategoride durur; önceki görüntüde bu kategori yoksa ilk tur sessiz referanstır.
        snap["tasks_ms"] = {f'{t.get("path") or ""}{t.get("name") or ""}': str(t.get("run") or "") for t in tasks if t.get("ms")}
    if services is not None:
        snap["services"] = {_USER_SVC_RE.sub("_*", str(s.get("name") or "")): str(s.get("bin") or "") for s in services}
    return snap


def _short(name):
    """Uyarının susturma anahtarı olarak kullanılacak kısa ad."""
    return name.split(" | ")[-1].split("\\")[-1] or name


def key_norm(key):
    """Karşılaştırma anahtarı: sürüm numaraları, {GUID}'ler ve kullanıcı SID'leri '#' olur. Güncelleyiciler her sürümde
    görev / servis adını değiştirir (GoogleUpdaterTaskUser159.0.8140.0{…}); bunlar "yeni kayıt" sayılmasın."""
    k = _GUID_RE.sub("{#}", str(key or "").lower())
    k = _SID_RE.sub("s-#", k)
    return _VER_RE.sub("#", k)


def diff(prev, cur, suspicious=lambda cmd: False, closed=False, high=frozenset()):
    """-> (uyarılar, olaylar)
    uyarılar: [(anahtar, düzey, ileti, ad)]   olaylar: [(düzey, ileti)]
    `high`: komutundan bağımsız olarak şüpheli sayılan {(kategori, anahtar)}.
    `prev` ya da `cur` içinde bulunmayan kategori (o turda okunamamış ya da yeni izlenmeye başlanmış) karşılaştırılmaz.
    """
    alerts, events = [], []
    when = " (Gözcü kapalıyken)" if closed else ""
    for cat, label in LABELS.items():
        if cat not in prev or cat not in cur:
            continue
        b = {key_norm(k): (k, v) for k, v in prev[cat].items()}
        c = {key_norm(k): (k, v) for k, v in cur[cat].items()}
        if b and not c and cat not in EMPTY_OK:                      # liste bir anda boşaldıysa okuma hatasıdır, "hepsi silindi" değildir
            continue
        for nk in sorted(c.keys() - b.keys()):
            key, cmd = c[nk]
            sus = suspicious(cmd) or (cat, key) in high
            if cat == "startup" and key.split(" | ")[0].endswith(ONESHOT) and not sus:
                events.append(("info", f"Tek seferlik başlangıç kaydı eklendi{when}: {key} → {cmd[:200]}"))
                continue
            what = "eklendi ya da etkinleştirildi" if cat.startswith("tasks") else "eklendi"
            tail = _TAIL.get(cat, _TAIL_DEFAULT)
            shown = key if cat in ("defex", "defrt") else f"{key} → {cmd[:300] or '(komut yok)'}"
            why = " — yüksek riskli" if cat in EMPTY_OK else " — şüpheli konum ya da komut"
            alerts.append((("persist", cat, nk, norm(cmd)), "high" if sus else "warn",
                           f"Yeni {label} {what}{when}: {shown}"
                           + (why if sus else "") + "." + tail, _short(key)))
        for nk in sorted(b.keys() - c.keys()):
            events.append(("info", f"{label.capitalize()} kaldırıldı{when}: {b[nk][0]}"))
        for nk in sorted(c.keys() & b.keys()):
            key = c[nk][0]
            old, new = b[nk][1], c[nk][1]
            if old == new or not old or not new:      # boş komut: o turda okunamamış (yetki / geçici hata), karar verme
                continue
            if norm(old) == norm(new):
                events.append(("info", f"{label.capitalize()} güncellendi (yalnızca sürüm){when}: {key}"))
                continue
            sus = suspicious(new) or (cat, key) in high
            alerts.append((("persist", cat, nk, norm(new)), "high" if sus else "warn",
                           f"{label.capitalize()} komutu değişti{when}: {key}: {old[:200]} → {new[:200]}"
                           + (" — şüpheli konum ya da komut" if sus else ""), _short(key)))
    return alerts, events
