"""
Gözcü - olay dosyası: aynı programa (ad + exe yolu) ait uyarıları tek bir "olay" altında toplar.

Veri kalıcı uyarı geçmişinden (alerts.jsonl) gelir; yeni izleme eklenmez. Bu modül yalnızca gruplama ve küçük ayıklama
işlevlerini taşır (saf mantık); programın imzası, SHA-256'sı, üst işlem zinciri, bağlandığı adresler ve kalıcılık kayıtları
sysdash.py içinde mevcut kaynaklardan (api_process, ülke / kuruluş veritabanı, kalıcılık listeleri) eklenir.

Eski uyarı kayıtlarında exe yolu yoktur (yalnızca ad): bunlar, aynı ada sahip TEK bir exe yolu varsa o olaya katılır, birden çok
yol varsa yalnızca ada göre ayrı bir grupta kalır (yanlış programa yapıştırılmaz).
"""
import ipaddress
import os
import re

LEVEL_RANK = {"high": 2, "warn": 1}
NONE_LABEL = "(programa bağlanmamış uyarılar)"
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def norm_exe(exe):
    exe = str(exe or "").strip()
    return os.path.normcase(os.path.normpath(exe)) if exe else ""


def group_key(name, exe):
    return f"{str(name or '').strip().lower()}|{norm_exe(exe)}"


def _new(name, exe):
    return {"key": group_key(name, exe), "name": name or NONE_LABEL, "named": bool(name), "exe": str(exe or ""),
            "first": None, "last": None, "count": 0, "high": 0, "warn": 0, "cats": {}, "pids": [], "parents": [], "rows": []}


def _add(g, r):
    t = r.get("t") or 0
    g["first"] = t if g["first"] is None else min(g["first"], t)
    g["last"] = t if g["last"] is None else max(g["last"], t)
    g["count"] += 1
    lvl = r.get("level")
    if lvl in ("high", "warn"):
        g[lvl] += 1
    cat = r.get("cat") or ""
    if cat:
        g["cats"][cat] = g["cats"].get(cat, 0) + 1
    pid = r.get("pid")
    if isinstance(pid, int) and pid not in g["pids"]:
        g["pids"].append(pid)
    par = str(r.get("parent") or "")
    if par and par not in g["parents"]:
        g["parents"].append(par)
    g["rows"].append(r)


def group_rows(rows, max_rows=200):
    """Uyarı satırları -> olay özetleri (son görülmeye göre yeniden eskiye). Her olayın `rows` listesi zaman sırasındadır."""
    groups = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        name = str(r.get("name") or "").strip()
        exe = str(r.get("exe") or "")
        k = group_key(name, exe)
        g = groups.get(k)
        if g is None:
            g = groups[k] = _new(name, exe)
        elif exe and not g["exe"]:
            g["exe"] = exe
        _add(g, r)
    # exe yolu bilinmeyen (eski) kayıtlar: aynı ada sahip tek bir yol varsa ona katıl
    by_name = {}
    for k, g in groups.items():
        if g["exe"] and g["named"]:
            by_name.setdefault(g["name"].lower(), []).append(k)
    for k, g in list(groups.items()):
        if g["exe"] or not g["named"]:
            continue
        cands = by_name.get(g["name"].lower(), [])
        if len(cands) == 1:
            tgt = groups[cands[0]]
            for r in g["rows"]:
                _add(tgt, r)
            del groups[k]
    out = []
    for g in groups.values():
        g["rows"].sort(key=lambda r: r.get("t") or 0)
        g["total_rows"] = len(g["rows"])
        g["rows"] = g["rows"][-max_rows:]
        g["pids"] = g["pids"][-5:]
        g["cats"] = [{"cat": c, "n": n} for c, n in sorted(g["cats"].items(), key=lambda kv: -kv[1])]
        g["level"] = "high" if g["high"] else ("warn" if g["warn"] else "info")
        out.append(g)
    out.sort(key=lambda g: g["last"] or 0, reverse=True)
    return out


def find(groups, key):
    return next((g for g in groups if g["key"] == key), None)


def extract_ips(texts, limit=40):
    """Uyarı iletilerinde geçen IPv4 adresleri (sırayla, tekrarsız). Yerel ağ / döngü adresleri de döner; sınıflandırma çağırana ait."""
    seen, out = set(), []
    for t in texts:
        for m in _IPV4.findall(str(t or "")):
            try:
                ip = str(ipaddress.ip_address(m))
            except ValueError:
                continue
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
                if len(out) >= limit:
                    return out
    return out


def touches(name, exe, text):
    """`text` (başlangıç komutu, görev komutu, servis yolu, olay iletisi) bu programa mı değiniyor? Yol biliniyorsa yol, değilse ad
    (tam bir sözcük olarak, en az 4 karakter) aranır; kısa adlar rastgele eşleşmesin."""
    low = str(text or "").lower().replace("/", "\\")
    exe = norm_exe(exe)
    if exe:
        return exe.replace("/", "\\") in low
    n = str(name or "").strip().lower()
    return len(n) >= 4 and re.search(r"(?<![\w.-])" + re.escape(n) + r"(?![\w-])", low) is not None
