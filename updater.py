"""
Gözcü - yeni sürüm denetimi.

GitHub'ın herkese açık sürüm listesini okur (kimlik doğrulama yok, kişisel veri gönderilmez; yalnızca
"Gozcu" kullanıcı aracısı). Kendiliğinden hiçbir şey indirmez ya da kurmaz: denetim yalnızca daha yeni bir sürüm
olup olmadığını ve sürüm sayfasının adresini bildirir; otomatik denetim varsayılan olarak kapalıdır.
İndirip kurma (download_exe + swap_exe) yalnızca kullanıcı panelde "indir ve kur"a basıp onaylayınca çalışır.
"""
import hashlib
import json
import os
import re
import urllib.error
import urllib.request

API = "https://api.github.com/repos/{repo}/releases?per_page=20"
PAGE = "https://github.com/{repo}/releases"


def parse_version(s):
    """'v0.4.1' / '0.4.1.0' -> (0, 4, 1). Sondaki sıfırlar atılır; sayı yoksa ()."""
    m = re.match(r"\s*v?(\d+(?:\.\d+){0,3})", str(s or ""), re.I)      # yalnızca baştaki sayılar: "0.6.0-rc1" -> 0.6.0
    nums = [int(x) for x in m.group(1).split(".")] if m else []
    while nums and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def is_newer(candidate, current):
    c = parse_version(candidate)
    return bool(c) and c > parse_version(current)


def pick_latest(releases):
    """Taslak olmayan sürümlerden numarası en büyük olanı -> {"tag", "url", "assets": {ad: adres}} ya da None."""
    best = None
    for r in releases or []:
        if not isinstance(r, dict) or r.get("draft"):
            continue
        tag = str(r.get("tag_name") or "")
        v = parse_version(tag)
        if v and (best is None or v > best[0]):
            best = (v, tag, str(r.get("html_url") or ""), r.get("assets"))
    if not best:
        return None
    assets = {}
    for a in best[3] if isinstance(best[3], list) else []:
        if isinstance(a, dict) and a.get("name") and a.get("browser_download_url"):
            assets[str(a["name"])] = str(a["browser_download_url"])
    return {"tag": best[1], "url": best[2], "assets": assets}


def fetch_latest(repo, opener=None, timeout=10):
    """-> {"tag", "url"} ya da None (hiç sürüm yok). Ağ/HTTP hatasında RuntimeError."""
    req = urllib.request.Request(API.format(repo=repo),
                                 headers={"User-Agent": "Gozcu", "Accept": "application/vnd.github+json"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
            data = json.loads(r.read(2 * 1024 * 1024).decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"GitHub yanıtı: HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f"Bağlantı kurulamadı: {getattr(e, 'reason', e)}")
    except ValueError:
        raise RuntimeError("GitHub yanıtı çözülemedi")
    latest = pick_latest(data if isinstance(data, list) else [])
    if latest:
        if not latest["url"].startswith(f"https://github.com/{repo}/"):
            latest["url"] = PAGE.format(repo=repo)      # yalnızca kendi depomuzun sayfasına yönlendir
        ok = f"https://github.com/{repo}/releases/download/"   # dosyalar da yalnızca kendi depomuzun sürümlerinden
        latest["assets"] = {n: u for n, u in latest["assets"].items() if u.startswith(ok)}
    return latest


# ---- yeni sürümü indirip kurma (yalnızca kullanıcı panelden isteyince; Gozcu.exe için)
ASSET_EXE, ASSET_SHA = "Gozcu.exe", "Gozcu.exe.sha256"
MAX_EXE_BYTES = 200 * 1024 * 1024


def download_exe(latest, dest, opener=None, progress=None, timeout=60):
    """Sürümdeki Gozcu.exe'yi `dest` yoluna indirir ve sürümdeki SHA-256 ile karşılaştırır. -> sha256 (hex).

    Özet tutmazsa, dosya bir Windows programı değilse ya da sürümde dosyalar eksikse RuntimeError; `dest` silinir.
    Not: özet dosyası aynı sürümden gelir; bozuk/yarım indirmeyi yakalar, yayımcı kimliğini kanıtlamaz
    (exe imzasızdır). Güven, HTTPS üzerinden kendi GitHub depomuzun sürüm sayfasına dayanır.
    """
    opener = opener or urllib.request.urlopen
    assets = (latest or {}).get("assets") or {}
    if ASSET_EXE not in assets or ASSET_SHA not in assets:
        raise RuntimeError("Sürümde Gozcu.exe ya da Gozcu.exe.sha256 dosyası yok")
    hdr = {"User-Agent": "Gozcu"}
    try:
        with opener(urllib.request.Request(assets[ASSET_SHA], headers=hdr), timeout=timeout) as r:
            want = (r.read(4096).decode("ascii", "replace").split() or [""])[0].lower()
        if not re.fullmatch(r"[0-9a-f]{64}", want):
            raise RuntimeError("Sürümdeki SHA-256 dosyası okunamadı")
        h = hashlib.sha256()
        size = 0
        with opener(urllib.request.Request(assets[ASSET_EXE], headers=hdr), timeout=timeout) as r, open(dest, "wb") as f:
            total = int((getattr(r, "headers", None) or {}).get("Content-Length") or 0)
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                if size == 0 and chunk[:2] != b"MZ":
                    raise RuntimeError("İndirilen dosya bir Windows programı değil")
                size += len(chunk)
                if size > MAX_EXE_BYTES:
                    raise RuntimeError("İndirilen dosya beklenenden çok büyük")
                h.update(chunk)
                f.write(chunk)
                if progress:
                    progress(f"İndiriliyor… %{size * 100 // total}" if total else f"İndiriliyor… {size // (1024 * 1024)} MB")
        if size == 0:
            raise RuntimeError("İndirilen dosya boş")
        if h.hexdigest() != want:
            raise RuntimeError("İndirilen dosyanın SHA-256 özeti sürümdekiyle uyuşmuyor; kurulmadı")
        return want
    except BaseException as e:
        try:
            os.remove(dest)
        except OSError:
            pass
        if isinstance(e, urllib.error.HTTPError):
            raise RuntimeError(f"İndirilemedi: HTTP {e.code}")
        if isinstance(e, urllib.error.URLError):
            raise RuntimeError(f"Bağlantı kurulamadı: {e.reason}")
        raise


def swap_exe(current, new):
    """Çalışan exe'nin yerine yenisini koyar. Windows çalışan dosyanın üzerine yazdırmaz ama yeniden adlandırmaya
    izin verir: eski dosya `<ad>.old` olur (bir sonraki açılışta silinir). Yenisi yerine konamazsa eski geri alınır."""
    old = current + ".old"
    try:
        os.remove(old)
    except OSError:
        pass
    os.replace(current, old)
    try:
        os.replace(new, current)
    except OSError:
        os.replace(old, current)
        raise


def cleanup_leftovers(current):
    """Önceki güncellemeden kalan `.old` / yarım `.new` dosyalarını siler (açılışta)."""
    for p in (current + ".old", current + ".new"):
        try:
            os.remove(p)
        except OSError:
            pass
