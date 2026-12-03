"""
Gözcü - tarayıcı uzantısı denetimi (Chrome, Edge, Brave).

Tarayıcı uzantıları, kötü amaçlı yazılımın ve reklam / casus yazılımın en yaygın yollarından biridir: tüm sitelerdeki sayfaları
okuyabilir, çerezleri alabilir, trafiği yönlendirebilir. Bu modül her profilin `Secure Preferences` / `Preferences` dosyasındaki
uzantı kayıtlarını ve `Extensions\\<kimlik>\\<sürüm>\\manifest.json` dosyalarını SALT OKUNUR okur; internete çıkmaz, hiçbir şeyi
değiştirmez ve kaldırma eylemi sunmaz (kullanıcı tarayıcının uzantı sayfasına yönlendirilir).

persist.py gibi anlık görüntü karşılaştırır: ilk çalıştırma sessiz referanstır; sonradan eklenen ya da izinleri genişleyen uzantı uyarı
üretir. Burada sisteme dokunan tek şey dosya okumadır ve kök klasörler dışarıdan verilir (testlerde geçici klasör).
"""
import json
import os
import re

BROWSERS = (("Chrome", ("Google", "Chrome", "User Data"), "chrome"),
            ("Edge", ("Microsoft", "Edge", "User Data"), "edge"),
            ("Brave", ("BraveSoftware", "Brave-Browser", "User Data"), "brave"))
ID_RE = re.compile(r"^[a-p]{32}$")
MAX_JSON = 4 * 1024 * 1024
PROFILE_RE = re.compile(r"^(Default|Profile \d+)$")

# Chrome'un Manifest::Location değerleri
LOC_INTERNAL, LOC_EXT_PREF, LOC_EXT_REG, LOC_UNPACKED, LOC_COMPONENT = 1, 2, 3, 4, 5
LOC_EXT_PREF_DL, LOC_EXT_POLICY_DL, LOC_CMDLINE, LOC_EXT_POLICY, LOC_EXT_COMPONENT = 6, 7, 8, 9, 10

SOURCES = {"store": "Mağaza", "nostore": "Mağaza dışı", "manual": "Elle yüklenmiş (paketlenmemiş)",
           "program": "Başka bir program kurdu", "policy": "Kurum ilkesi"}

BROAD_HOSTS = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/"}
# izin -> (kısa ad, açıklama)
RISKY_APIS = {
    "webRequest": ("webRequest", "Tarayıcının tüm ağ isteklerini görebilir"),
    "webRequestBlocking": ("webRequest (engelleme)", "Ağ isteklerini engelleyip değiştirebilir"),
    "cookies": ("cookies", "Çerezleri (oturum bilgileri dahil) okuyabilir"),
    "nativeMessaging": ("nativeMessaging", "Bilgisayardaki yerel programlarla konuşabilir"),
    "debugger": ("debugger", "Sayfaları hata ayıklayıcı gibi tamamen kontrol edebilir"),
    "proxy": ("proxy", "Tarayıcının proxy ayarını değiştirebilir"),
    "management": ("management", "Diğer uzantıları yönetebilir"),
}
HOSTS_FLAG = ("tüm siteler", "Tüm sitelerdeki sayfaları okuyabilir ve değiştirebilir")
CONTENT_FLAG = ("tüm sitelerde içerik betiği", "Her sayfaya kendi betiğini enjekte edebilir")


def _load_json(path):
    try:
        if os.path.getsize(path) > MAX_JSON:
            return None
        with open(path, "r", encoding="utf-8-sig") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def resolve_name(manifest, ext_dir, ext_id=""):
    """Manifest adı `__MSG_xxx__` ise `_locales` altındaki dil dosyasından çözer."""
    name = str(manifest.get("name") or "")
    m = re.fullmatch(r"__MSG_(.+?)__", name)
    if not m:
        return name.strip() or ext_id
    key = m.group(1).lower()
    loc_dir = os.path.join(ext_dir, "_locales")
    try:
        have = sorted(os.listdir(loc_dir))
    except OSError:
        return ext_id
    order = [str(manifest.get("default_locale") or ""), "en", "en_US", "tr"] + have
    seen = set()
    for loc in order:
        if not loc or loc in seen or loc not in have:
            continue
        seen.add(loc)
        msgs = _load_json(os.path.join(loc_dir, loc, "messages.json")) or {}
        for k, v in msgs.items():
            if str(k).lower() == key and isinstance(v, dict) and v.get("message"):
                return str(v["message"]).strip()[:120]
    return ext_id


def _strs(v):
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def permissions_of(manifest, prefs_entry=None):
    """-> (API izinleri, site izinleri, içerik betiği eşleşmeleri); hepsi sıralı, tekrarsız."""
    apis = set(_strs(manifest.get("permissions")))
    hosts = set(_strs(manifest.get("host_permissions")))
    scripts = set()
    for cs in manifest.get("content_scripts") or []:
        if isinstance(cs, dict):
            scripts.update(_strs(cs.get("matches")))
    ap = (prefs_entry or {}).get("active_permissions")
    if isinstance(ap, dict):
        apis.update(_strs(ap.get("api")))
        hosts.update(_strs(ap.get("explicit_host")))
        scripts.update(_strs(ap.get("scriptable_host")))
    # MV2'de site izinleri `permissions` içinde durur: desenleri ayır
    for p in list(apis):
        if "://" in p or p == "<all_urls>":
            apis.discard(p)
            hosts.add(p)
    return sorted(apis), sorted(hosts), sorted(scripts)


def risk_flags(apis, hosts, scripts):
    """-> [(kısa ad, açıklama)] — geniş izinler."""
    out = []
    if any(h in BROAD_HOSTS for h in hosts):
        out.append(HOSTS_FLAG)
    if any(s in BROAD_HOSTS for s in scripts):
        out.append(CONTENT_FLAG)
    for a in apis:
        if a in RISKY_APIS:
            out.append(RISKY_APIS[a])
    return out


def classify_source(location, from_webstore):
    if location in (LOC_UNPACKED, LOC_CMDLINE):
        return "manual"
    if location in (LOC_EXT_POLICY, LOC_EXT_POLICY_DL):
        return "policy"
    if location in (LOC_EXT_PREF, LOC_EXT_REG, LOC_EXT_PREF_DL):
        return "program"
    return "store" if from_webstore else "nostore"


def _enabled(entry):
    dr = entry.get("disable_reasons")
    if dr and (isinstance(dr, list) or (isinstance(dr, int) and dr != 0)):
        return False
    return entry.get("state", 1) in (1, None)


def _latest_version_dir(ext_root, ext_id, hint=""):
    base = os.path.join(ext_root, ext_id)
    try:
        vers = [d for d in os.listdir(base) if os.path.isfile(os.path.join(base, d, "manifest.json"))]
    except OSError:
        return None
    if not vers:
        return None
    hint = hint.replace("/", os.sep).split(os.sep)[-1] if hint else ""
    if hint in vers:
        return os.path.join(base, hint)

    def key(v):
        return [int(x) if x.isdigit() else 0 for x in re.split(r"[._\-]", v)]
    return os.path.join(base, sorted(vers, key=key)[-1])


def read_profile(profile_dir):
    """Bir profildeki uzantılar -> [kayıt]. Okunamayan dosya sessizce atlanır."""
    secure = _load_json(os.path.join(profile_dir, "Secure Preferences")) or {}
    plain = _load_json(os.path.join(profile_dir, "Preferences")) or {}
    merged = {}
    for src in (plain, secure):          # Secure Preferences öncelikli
        st = ((src.get("extensions") or {}).get("settings") or {})
        if isinstance(st, dict):
            for k, v in st.items():
                if isinstance(v, dict):
                    merged.setdefault(k, {}).update(v)
    ext_root = os.path.join(profile_dir, "Extensions")
    out = []
    for ext_id, e in merged.items():
        if not ID_RE.match(ext_id):
            continue
        loc = e.get("location")
        if loc in (LOC_COMPONENT, LOC_EXT_COMPONENT):
            continue
        ext_dir = _latest_version_dir(ext_root, ext_id, str(e.get("path") or ""))
        manifest = _load_json(os.path.join(ext_dir, "manifest.json")) if ext_dir else None
        if manifest is None and isinstance(e.get("manifest"), dict):
            manifest = e["manifest"]
        if manifest is None and loc == LOC_UNPACKED and isinstance(e.get("path"), str) and os.path.isabs(e["path"]):
            ext_dir = e["path"]
            manifest = _load_json(os.path.join(ext_dir, "manifest.json"))
        if not manifest or "theme" in manifest:
            continue          # silinmiş kalıntı ya da tema
        apis, hosts, scripts = permissions_of(manifest, e)
        flags = risk_flags(apis, hosts, scripts)
        src = classify_source(loc, bool(e.get("from_webstore")))
        out.append({"id": ext_id, "name": resolve_name(manifest, ext_dir or "", ext_id)[:120],
                    "version": str(manifest.get("version") or e.get("version") or "")[:40], "enabled": _enabled(e),
                    "source": src, "location": loc if isinstance(loc, int) else 0,
                    "path": str(e.get("path") or "")[:260] if src == "manual" else "",
                    "apis": apis, "hosts": hosts, "scripts": scripts, "flags": [f[0] for f in flags],
                    "flag_info": {f[0]: f[1] for f in flags}})
    return out


def profile_names(user_data):
    ls = _load_json(os.path.join(user_data, "Local State")) or {}
    cache = ((ls.get("profile") or {}).get("info_cache") or {})
    return {k: str(v.get("name") or "") for k, v in cache.items() if isinstance(v, dict)} if isinstance(cache, dict) else {}


def collect(local_appdata=None):
    """Tüm tarayıcılar ve profiller -> [uzantı kaydı] (her kayıtta tarayıcı, profil, anahtar)."""
    base = local_appdata or os.environ.get("LOCALAPPDATA") or ""
    out = []
    for bname, parts, scheme in BROWSERS:
        ud = os.path.join(base, *parts)
        try:
            dirs = sorted(d for d in os.listdir(ud) if PROFILE_RE.match(d))
        except OSError:
            continue
        names = profile_names(ud)
        for d in dirs:
            for e in read_profile(os.path.join(ud, d)):
                e.update(browser=bname, scheme=scheme, profile=names.get(d) or d, profile_dir=d,
                         key=f"{bname}|{d}|{e['id']}")
                out.append(e)
    return out


def manage_url(entry):
    """Tarayıcının kendi uzantı sayfası (adres çubuğuna yapıştırılır; web sayfası bu adresleri açamaz)."""
    if not ID_RE.match(str(entry.get("id") or "")):
        return ""
    scheme = entry.get("scheme") if entry.get("scheme") in ("chrome", "edge", "brave") else "chrome"
    return f"{scheme}://extensions/?id={entry['id']}"


# ---------------------------------------------------------------- anlık görüntü karşılaştırma
def snapshot(entries):
    """Karşılaştırılabilir görüntü: anahtar -> kısa kayıt (JSON'a yazılabilir)."""
    return {e["key"]: {"name": e["name"], "version": e["version"], "enabled": e["enabled"], "source": e["source"],
                       "browser": e["browser"], "profile": e["profile"], "flags": sorted(e["flags"]),
                       "perms": sorted(set(e["apis"]) | set(e["hosts"]) | {"cs:" + s for s in e["scripts"]})}
            for e in entries}


def diff(prev, cur, closed=False):
    """-> (uyarılar, olaylar)   uyarılar: [(anahtar, düzey, ileti, ad)]   olaylar: [(düzey, ileti)]"""
    alerts, events = [], []
    when = " (Gözcü kapalıyken)" if closed else ""
    if not isinstance(prev, dict) or not cur:
        return alerts, events          # ilk tur (referans) ya da liste bir anda boşaldı: okuma hatası olabilir
    for k in sorted(cur.keys() - prev.keys()):
        e = cur[k]
        where = f'{e["browser"]} ({e["profile"]})'
        risky = bool(e["flags"])
        off_store = e["source"] in ("nostore", "manual", "program")
        text = f'{where}: “{e["name"]}” uzantısı eklendi{when}'
        if risky or off_store:
            lvl = "high" if (risky and off_store) else "warn"
            why = []
            if off_store:
                why.append("kaynak: " + SOURCES[e["source"]].lower())
            if risky:
                why.append("geniş izinler: " + ", ".join(e["flags"]))
            alerts.append((("ext", k), lvl, f"{text} — {'; '.join(why)}. Siz eklemediyseniz tarayıcının uzantı sayfasından kaldırın.",
                           e["name"]))
        else:
            events.append(("info", text + " (mağazadan, geniş izin yok)"))
    for k in sorted(prev.keys() - cur.keys()):
        e = prev[k]
        events.append(("info", f'{e.get("browser", "")} ({e.get("profile", "")}): “{e.get("name", "")}” uzantısı kaldırıldı{when}'))
    for k in sorted(cur.keys() & prev.keys()):
        e, p = cur[k], prev[k]
        where = f'{e["browser"]} ({e["profile"]})'
        gained = sorted(set(e["perms"]) - set(p.get("perms") or []))
        new_flags = sorted(set(e["flags"]) - set(p.get("flags") or []))
        if new_flags:
            off_store = e["source"] in ("nostore", "manual", "program")
            alerts.append((("ext", k, "izin", tuple(new_flags)), "high" if off_store else "warn",
                           f'{where}: “{e["name"]}” uzantısının izinleri genişledi{when}: yeni geniş izinler: {", ".join(new_flags)}. '
                           "Uzantılar güncellenirken izin isteyebilir; beklemiyorsanız uzantıyı inceleyin.", e["name"]))
        elif gained:
            events.append(("info", f'{where}: “{e["name"]}” uzantısına izin eklendi{when}: {", ".join(gained)[:200]}'))
        if p.get("enabled") is False and e["enabled"]:
            events.append(("info", f'{where}: “{e["name"]}” uzantısı yeniden etkinleştirildi{when}'))
        if p.get("source") and e["source"] != p["source"] and e["source"] in ("manual", "program"):
            alerts.append((("ext", k, "kaynak", e["source"]), "warn",
                           f'{where}: “{e["name"]}” uzantısının kaynağı değişti{when}: {SOURCES.get(p["source"], p["source"])} → '
                           f'{SOURCES[e["source"]]}', e["name"]))
    return alerts, events
