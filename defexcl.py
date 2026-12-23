r"""
Gözcü - Microsoft Defender dışlaması ekleme / kaldırma kuralları (saf mantık; sisteme sysdash.py dokunur).

Dışlama korumayı zayıflatır. Bu yüzden yalnızca var olan, belirli bir dosya ya da klasör dışlanabilir; bütün sürücü, Windows,
program ve kullanıcı klasörlerinin kökleri ile zararlıların en sık kullandığı yerler (Temp, İndirilenler, Ortak, başlangıç
klasörleri) reddedilir. Uzantı ve işlem dışlaması bilerek sunulmaz: etkileri tek bir yerle sınırlı değildir.
"""
import json
import os
import re

import syspath

HOURS = (0, 1, 4, 24)          # 0: süresiz
# Değer komuta yazılmaz, ortam değişkeniyle geçer: yoldaki tırnak ya da $ işareti komut olarak çalışamaz
PS_ADD = "try { Add-MpPreference -ExclusionPath $env:GOZCU_DEFX -ErrorAction Stop } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }"
PS_REMOVE = PS_ADD.replace("Add-MpPreference", "Remove-MpPreference")

_RISKY = re.compile(r"\\(?:appdata\\local\\temp|appdata\\locallow\\temp|users\\public|downloads|\$recycle\.bin|programdata\\temp|"
                    r"windows\\start menu\\programs\\startup)(?:\\|$)")
_ROOTS = re.compile(r"^[a-z]:\\users(?:\\[^\\]+(?:\\appdata(?:\\(?:local|locallow|roaming))?)?)?$")


def _norm(p):
    return os.path.normcase(os.path.normpath(p))


def check(path, risky_dirs=(), realpath=os.path.realpath, exists=os.path.exists):
    r"""-> (dışlanacak gerçek yol, hata). Denetim hem yazılan hem gerçek yola uygulanır: kısa adlar (PROGRA~1) ve bağlantı
    noktaları reddi atlatamaz. `risky_dirs`: kullanıcının taşınmış olabilecek İndirilenler / Temp klasörleri."""
    raw = str(path or "").strip().strip('"').strip()
    if not raw or any(c in raw for c in '*?"<>|%') or any(ord(c) < 32 for c in raw):
        return "", "Tek bir dosya ya da klasörün tam yolunu yazın (*, ? ve % kabul edilmez)"
    if raw.startswith(("\\\\", "//")):
        return "", "Ağ ve aygıt yolları dışlanamaz"
    if not re.match(r"^[A-Za-z]:[\\/]", raw) or ":" in raw[2:]:
        return "", "Sürücü harfiyle başlayan tam yolu yazın (ör. D:\\Projeler\\uygulama)"
    if not exists(raw):
        return "", "Bu dosya ya da klasör bulunamadı"
    try:
        real = realpath(raw)
    except OSError:
        return "", "Yolun gerçek konumu belirlenemedi"
    if real.startswith("\\\\"):
        return "", "Ağ ve aygıt yolları dışlanamaz"
    pf = [_norm(p) for p in (syspath.PROGRAMFILES, syspath.PROGRAMFILES_X86, syspath.PROGRAMDATA)]
    win = _norm(syspath.WINDIR)
    risky = [_norm(f) for d in risky_dirs if d for f in (d, realpath(d))]
    for p in {_norm(raw), _norm(real)}:
        if len(p) <= 3:
            return "", "Bütün bir sürücü dışlanamaz; içindeki belirli bir klasörü seçin"
        if p == win or p.startswith(win + "\\"):
            return "", "Windows klasörü ve içindekiler dışlanamaz"
        if p in pf or _ROOTS.match(p):
            return "", "Bu klasörün tamamı dışlanamaz; içindeki belirli bir klasörü ya da dosyayı seçin"
        if _RISKY.search(p) or any(p == r or p.startswith(r + "\\") for r in risky):
            return "", ("Temp, İndirilenler, Ortak, Geri Dönüşüm Kutusu ve başlangıç klasörleri dışlanamaz: zararlılar en çok "
                        "buraları kullanır. Dosyayı kendi klasörüne taşıyıp orayı dışlayın")
        if any(r.startswith(p + "\\") for r in risky):
            return "", "Bu klasör Temp ya da İndirilenler klasörünü içeriyor; daha dar bir klasör seçin"
    return os.path.normpath(real), ""


def find(paths, path):
    """Listedeki yazılışıyla dışlama (büyük/küçük harf ve sondaki \\ yok sayılır) ya da ''."""
    want = str(path or "").rstrip("\\").lower()
    return next((p for p in paths if want and p.rstrip("\\").lower() == want), "")


class Timers:
    """Süreli dışlamalar: {yol: bitiş}. Gözcü kapanıp açılsa da kalır."""

    def __init__(self, path):
        self.path, self.items = path, {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                self.items = {str(k): float(v) for k, v in json.load(f).items()}
        except (OSError, ValueError, TypeError, AttributeError):
            pass

    def _write(self, items):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(items, f, ensure_ascii=False)
        os.replace(tmp, self.path)
        self.items = items

    def set(self, path, until):
        """Yazılamazsa OSError: süresi izlenemeyecek bir dışlama hiç eklenmesin."""
        self._write({**self.items, path: until})

    def drop(self, path):
        items = {k: v for k, v in self.items.items() if k.lower() != path.lower()}
        if len(items) != len(self.items):
            try:
                self._write(items)
            except OSError:
                self.items = items

    def until(self, path):
        return next((v for k, v in self.items.items() if k.lower() == str(path).lower()), 0)

    def due(self, now):
        return [k for k, v in self.items.items() if v <= now]


def browse(path, drives, limit=1000):
    """Gözat listesi: boş yol sürücüleri, klasör yolu içindekileri verir. -> {"path", "up", "items": [{"name", "path", "dir"}], "cut"}
    Yalnızca adlar okunur. Gizli sistem öğeleri gösterilmez. Ağ yolları açılmaz."""
    raw = str(path or "").strip()
    if not raw:
        return {"path": "", "up": None, "items": [{"name": d, "path": d, "dir": True} for d in drives], "cut": False}
    if not re.match(r"^[A-Za-z]:[\\/]", raw) or ":" in raw[2:]:
        raise ValueError("Geçersiz klasör yolu")
    p = os.path.normpath(raw)
    if os.path.isfile(p):
        p = os.path.dirname(p)
    items, cut = [], False
    with os.scandir(p) as it:
        for e in it:
            try:
                attrs = e.stat(follow_symlinks=False).st_file_attributes
                is_dir = e.is_dir()
            except OSError:
                continue
            if attrs & 0x6 == 0x6:             # gizli + sistem
                continue
            items.append({"name": e.name, "path": e.path, "dir": is_dir})
            if len(items) >= limit:
                cut = True
                break
    items.sort(key=lambda i: (not i["dir"], i["name"].lower()))
    up = os.path.dirname(p)
    return {"path": p, "up": "" if up == p else up, "items": items, "cut": cut}
