"""
Gözcü - oturum açma denemeleri (Windows Güvenlik olay günlüğü; yönetici gerekir).

  - 4625 (başarısız oturum açma): aynı kaynaktan 10 dakikada 5+ yanlış deneme, ya da tüm kaynaklardan 20+ -> uyarı
  - 4624 tür 10 (Uzak Masaüstü ile başarılı oturum): internetteki bir adresten -> uyarı, yerel ağdan -> bilgi
"""
import ipaddress
import os
import time
from collections import deque

import syspath

WINDOW = 600
SOURCE_HIGH = 5
TOTAL_HIGH = 20
FAILS_SHOWN = 500          # panelde listelenen en yeni başarısız deneme sayısı
LOCAL_SRC = ("", "-", "127.0.0.1", "::1")       # olay bu bilgisayarın kendisinden (kilit ekranı, yerel oturum)
STATUS = {"0xc000006a": "yanlış parola", "0xc0000064": "böyle bir kullanıcı yok", "0xc0000234": "hesap kilitli",
          "0xc0000072": "hesap devre dışı", "0xc000006f": "izin verilmeyen saat", "0xc0000070": "izin verilmeyen bilgisayar",
          "0xc0000193": "hesabın süresi dolmuş", "0xc0000071": "parolanın süresi dolmuş", "0xc0000133": "saat uyuşmuyor",
          "0xc000015b": "bu oturum türüne izin yok"}
LOGON_TYPES = {2: "klavyeden", 3: "ağ", 4: "zamanlanmış görev", 5: "hizmet", 7: "kilit açma", 8: "ağ (düz metin)",
               9: "farklı kimlikle (runas /netonly)", 10: "Uzak Masaüstü", 11: "önbellek"}
# eski parolayı saklamış bir görev ya da hizmet bu türlerle dener
STORED_HINT = {4: "zamanlanmış görev", 5: "hizmet"}

# Chrome ve Edge kayıtlı parolaları doldurmadan / göstermeden önce Windows hesabının parolası olup olmadığını anlamak için
# boş parolayla oturum açmayı dener; hesabın parolası varsa Windows bunu "yanlış parola" (4625, tür 2) olarak yazar.
# Yalnızca yöneticilerin yazabildiği Program Files'taki tarayıcıdan gelen bu kayıtlar saldırı sayılmaz (listede kalır).
_BROWSERS = ((r"Google\Chrome\Application\chrome.exe", "Chrome"), (r"Microsoft\Edge\Application\msedge.exe", "Edge"))
BROWSER_PATHS = {os.path.normcase(os.path.join(root, rel)): name
                 for root in {syspath.PROGRAMFILES, syspath.PROGRAMFILES_X86} for rel, name in _BROWSERS}

PS_QUERY = (
    # 4624 (başarılı oturum) dakikada onlarca kez yazılır (servisler); yalnızca Uzak Masaüstü (tür 10) ve
    # kilit açma / Uzak Masaüstü'ne yeniden bağlanma (tür 7) istenir.
    "$xp = \"*[System[TimeCreated[timediff(@SystemTime) <= $env:GOZCU_MS]] and (System[EventID=4625] or"
    " (System[EventID=4624] and EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7']))]\";"
    " Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 1000 -ErrorAction SilentlyContinue | ForEach-Object {"
    " $x = [xml]$_.ToXml(); $d = @{}; foreach($n in $x.Event.EventData.Data){ $d[$n.Name] = $n.'#text' };"
    " [pscustomobject]@{ rid=$_.RecordId; id=$_.Id; t=[int64](($_.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds);"
    " user=\"$($d.TargetUserName)\"; ip=\"$($d.IpAddress)\"; ws=\"$($d.WorkstationName)\"; lt=\"$($d.LogonType)\";"
    " st=\"$($d.Status)\"; sub=\"$($d.SubStatus)\"; proc=\"$($d.ProcessName)\" } } | ConvertTo-Json -Compress")


def _public(ip):
    try:
        a = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    return a.is_global and not (a.version == 4 and a in ipaddress.ip_network("100.64.0.0/10"))


def _proc(path):
    """Tam yoldan yalnızca dosya adı (svchost.exe); boş ya da '-' -> ''"""
    name = str(path or "").strip().replace("/", "\\").rsplit("\\", 1)[-1]
    return "" if name in ("", "-") else name


def _how(fs):
    """Denemelerin oturum türü ve süreci: 'Oturum türü: kilit açma; süreç: LogonUI.exe.'"""
    types = sorted({f["lt"] for f in fs if f["lt"]})
    procs = sorted({f["proc"] for f in fs if f["proc"]}, key=str.lower)
    parts = []
    if types:
        parts.append("Oturum türü: " + ", ".join(f"{LOGON_TYPES.get(t, 'tür')} ({t})" for t in types[:4]))
    if procs:
        parts.append(("süreç: " if parts else "Süreç: ") + ", ".join(procs[:4]))
    out = (" " + "; ".join(parts) + ".") if parts else ""
    stored = sorted({STORED_HINT[t] for t in types if t in STORED_HINT})
    if stored:
        out += f" Eski parolayı saklamış bir {' ya da '.join(stored)} olabilir; parolayı güncelleyin."
    return out


def _probe(r):
    """Tarayıcının boş parola denetimi mi? -> tarayıcı adı ya da ''"""
    if str(r.get("id")) != "4625" or str(r.get("lt") or "") != "2":
        return ""
    if str(r.get("ip") or "").strip() not in LOCAL_SRC:
        return ""
    if str(r.get("sub") or r.get("st") or "").lower() != "0xc000006a":
        return ""
    return BROWSER_PATHS.get(os.path.normcase(str(r.get("proc") or "").strip()), "")


def normalize(rows):
    out = []
    for r in rows or []:
        try:
            out.append({"probe": _probe(r),"rid": int(r.get("rid") or 0), "id": int(r.get("id") or 0), "t": float(r.get("t") or 0),
                        "user": str(r.get("user") or "").strip() or "?", "ip": str(r.get("ip") or "").strip(),
                        "ws": str(r.get("ws") or "").strip(), "proc": _proc(r.get("proc")),
                        "lt": int(r.get("lt") or 0) if str(r.get("lt") or "").isdigit() else 0,
                        "why": STATUS.get(str(r.get("sub") or r.get("st") or "").lower(), "")
                        or STATUS.get(str(r.get("st") or "").lower(), "")})
        except (TypeError, ValueError):
            continue
    return out


class LogonWatch:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.fails = deque()          # başarısız denemeler (son 24 saat)
        self.seen = set()
        self.seen_q = deque()
        self.rdp = deque(maxlen=50)   # başarılı Uzak Masaüstü oturumları
        self.status = "başlatılmadı"

    def feed(self, rows):
        """Yeni olayları işler. -> (uyarılar [(anahtar, düzey, ileti)], olaylar [(düzey, ileti)])"""
        now = self.clock()
        new = []
        for r in sorted(normalize(rows), key=lambda r: r["t"]):
            # aynı olay sonraki sorguda yeniden gelir: kayıt numarasıyla (yoksa içeriğiyle) bir kez say
            key = r["rid"] or (r["id"], r["t"], r["user"], r["ip"], r["ws"])
            if key in self.seen:
                continue
            self.seen.add(key)
            self.seen_q.append(key)
            if len(self.seen_q) > 5000:
                self.seen.discard(self.seen_q.popleft())
            new.append(r)
        alerts, events = [], []
        for r in new:
            if r["id"] == 4625:
                self.fails.append(r)
            elif r["id"] == 4624 and r["lt"] in (10, 7):
                if r["lt"] == 7 and r["ip"] in LOCAL_SRC:
                    continue                 # bu bilgisayarın başında kilit açma
                self.rdp.append(r)
                src = r["ip"] or r["ws"] or "?"
                if _public(r["ip"]):
                    alerts.append((("logon", "rdp", r["ip"], r["user"].lower()), "warn",
                                   f"İnternetteki bir adresten Uzak Masaüstü ile oturum açıldı: {r['user']} ← {r['ip']}. "
                                   f"Siz değilseniz parolanızı değiştirin ve Uzak Masaüstü'nü internete kapatın."))
                else:
                    events.append(("info", f"Uzak Masaüstü ile oturum açıldı: {r['user']} ← {src}"))
        while self.fails and self.fails[0]["t"] < now - 86400:
            self.fails.popleft()
        recent = [f for f in self.fails if f["t"] >= now - WINDOW and not f.get("probe")]
        by_src = {}
        for f in recent:
            by_src.setdefault("yerel" if f["ip"] in LOCAL_SRC else f["ip"], []).append(f)
        for src, fs in by_src.items():
            # bu bilgisayarın başındaki yazım hataları için eşik iki katıdır (kilit ekranında parolayı yanlış yazmak)
            if len(fs) >= (2 * SOURCE_HIGH if src == "yerel" else SOURCE_HIGH) and any(f in new for f in fs):
                users = sorted({f["user"] for f in fs})
                why = sorted({f["why"] for f in fs if f["why"]})
                where = "internetten" if _public(src) else "yerel ağdan" if src not in ("yerel",) else "bu bilgisayarda"
                alerts.append((("logon", "fail", src), "high" if _public(src) or len(fs) >= 2 * SOURCE_HIGH else "warn",
                               f"Parola denemesi: son {WINDOW // 60} dakikada {src} kaynağından ({where}) {len(fs)} başarısız "
                               f"oturum açma; denenen kullanıcı adları: {', '.join(users[:6])}"
                               + (f" ({', '.join(why)})" if why else "") + "." + _how(fs)
                               + (" Uzak Masaüstü internete açıksa kapatın ya da yalnızca Tailscale/VPN'den erişilebilir yapın." if _public(src) else "")))
        if len(recent) >= TOTAL_HIGH and len(by_src) > 1 and any(f in new for f in recent):
            alerts.append((("logon", "spray"), "high",
                           f"Parola denemesi: son {WINDOW // 60} dakikada {len(by_src)} farklı kaynaktan toplam {len(recent)} başarısız oturum açma."))
        return alerts, events

    def summary(self):
        now = self.clock()
        day = [f for f in self.fails if f["t"] >= now - 86400]
        real = [f for f in day if not f.get("probe")]
        return {"status": self.status, "fails_24h": len(real), "probes_24h": len(day) - len(real),
                "sources": len({f["ip"] or f["ws"] for f in real}),
                # Windows güvenlik günlüğü küçükse olaylar dakikalar içinde silinir; Gözcü'nün kopyası 24 saat durur
                "fails": [{"t": f["t"], "user": f["user"], "ip": "" if f["ip"] in LOCAL_SRC else f["ip"], "ws": f["ws"],
                           "where": "bu bilgisayar" if f["ip"] in LOCAL_SRC else "internet" if _public(f["ip"]) else "yerel ağ",
                           "lt": f["lt"], "type": LOGON_TYPES.get(f["lt"], ""), "proc": f["proc"], "why": f["why"],
                           "probe": f.get("probe", "")}
                          for f in day[-FAILS_SHOWN:]][::-1],
                "rdp": [{"t": r["t"], "user": r["user"], "ip": r["ip"] or r["ws"]} for r in list(self.rdp)[-5:]][::-1]}
