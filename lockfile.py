"""
Gözcü - silinemeyen dosyalar: "bu dosyayı / klasörü kim kullanıyor?" ve güvenli silme.

  - Kilitleyen programlar Windows Restart Manager ile bulunur (yönetici gerekmez; Windows'un "dosya kullanımda"
    penceresinin kullandığı arayüz).
  - Silme önce Geri Dönüşüm Kutusu'na taşımadır (geri alınabilir). Geri Dönüşüm Kutusu olmayan sürücülerde
    (USB bellek, ağ sürücüsü) Gözcü silmez.
  - "Yeniden başlatınca sil" kalıcıdır; Windows açılırken, dosyayı tutan programlar başlamadan siler (yönetici gerekir).
  - Dosya sahipliğini zorla alma / izinleri değiştirme bilerek yoktur. Windows klasörü, sürücü kökleri, kullanıcı
    klasörünün kendisi ve Gözcü'nün kendi dosyaları reddedilir.
"""
import ctypes
import os
from ctypes import wintypes as W

import syspath

APP_TYPES = {0: "bilinmiyor", 1: "pencereli uygulama", 2: "uygulama", 3: "Windows servisi", 4: "Dosya Gezgini",
             5: "konsol uygulaması", 1000: "kritik sistem işlemi"}
MAX_FILES = 3000                 # bir klasörde kilit aranan en çok dosya
MAX_REBOOT_ITEMS = 5000
ERROR_MORE_DATA = 234
FILE_ATTRIBUTE_REPARSE_POINT = 0x400


class _FILETIME(ctypes.Structure):
    _fields_ = [("lo", W.DWORD), ("hi", W.DWORD)]


class _RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [("pid", W.DWORD), ("start", _FILETIME)]


class _RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [("process", _RM_UNIQUE_PROCESS), ("app", W.WCHAR * 256), ("service", W.WCHAR * 64),
                ("type", ctypes.c_int), ("status", W.ULONG), ("session", W.DWORD), ("restartable", W.BOOL)]


def _forms(path):
    """Yolun karşılaştırılacak biçimleri: yazıldığı hâli ve gerçek yolu (kısa 8.3 adlar, bağlantı noktaları çözülmüş)."""
    out = [os.path.normcase(os.path.abspath(path))]
    try:
        real = os.path.normcase(os.path.realpath(path))
        if real not in out:
            out.append(real)
    except OSError:
        pass
    return out


def resolve(path):
    """İşlemin yapılacağı gerçek yol (kısa adlar ve bağlantı noktaları çözülmüş)."""
    try:
        return os.path.realpath(path)
    except OSError:
        return os.path.abspath(path)


def refusal(path, protected=()):
    r"""Bu yol silinebilir mi? -> '' ya da nedeni. `protected`: ayrıca korunacak yollar (Gözcü'nün kendi klasörleri).
    Denetim yolun hem yazıldığı hâline hem gerçek yoluna uygulanır: C:\PROGRA~1 gibi kısa adlar, "Documents and Settings"
    gibi bağlantı noktaları, \\?\ ve \\sunucu\C$ biçimleri korumayı atlatamaz."""
    raw = str(path or "").strip()
    if not raw or any(c in raw for c in "*?\"<>|"):
        return "Geçerli bir dosya ya da klasör yolu yazın"
    if raw.startswith(("\\\\", "//")):
        return "Ağ ve aygıt yolları (\\\\ ile başlayan) desteklenmez; sürücü harfiyle başlayan yolu yazın (ör. C:\\…)"
    if ":" in raw[2:]:
        return "Geçerli bir dosya ya da klasör yolu yazın"            # C:\x::$DATA gibi akış adları
    forms = _forms(raw)
    env = os.environ
    windir = env.get("SystemRoot") or r"C:\Windows"
    # Ortam değişkenleri kullanıcı tarafından değiştirilebilir: Windows'un kendi bildirdiği yollar da korunur.
    guard = [windir, syspath.WINDIR, os.path.join(env.get("ProgramData") or r"C:\ProgramData", "Microsoft"),
             os.path.join(syspath.PROGRAMDATA, "Microsoft"),
             os.path.join(env.get("ProgramFiles") or r"C:\Program Files", "WindowsApps")]
    exact = [os.path.dirname(os.path.normpath(env.get("USERPROFILE") or r"C:\Users\x")),      # C:\Users
             env.get("USERPROFILE") or "", env.get("ProgramFiles") or "", env.get("ProgramFiles(x86)") or "",
             env.get("ProgramData") or "", syspath.PROGRAMDATA]
    guard = [f for g in guard for f in _forms(g)]
    exact = [f for e in exact if e for f in _forms(e)]
    own = [f for g in protected for f in _forms(g)]
    for p in forms:
        drive, rest = os.path.splitdrive(p)
        if not drive or drive.startswith("\\\\") or rest in ("", "\\", "/"):
            return "Sürücü kökü silinemez"
        if any(p == g or p.startswith(g + "\\") for g in guard):
            return "Windows'un kendi klasörlerindeki dosyalar silinmez"
        if p in exact:
            return "Bu klasörün kendisi silinmez; içindeki belirli bir dosyayı ya da klasörü seçin"
        if os.path.basename(p) in ("pagefile.sys", "hiberfil.sys", "swapfile.sys"):
            return "Windows'un sistem dosyası silinmez"
        if any(p == g or p.startswith(g + "\\") or g.startswith(p + "\\") for g in own):
            return "Gözcü'nün kendi dosyaları buradan silinmez"
    return ""


def files_under(path, limit=MAX_FILES):
    """Klasördeki dosyalar (en çok `limit`); dosyaysa kendisi. -> (liste, kesildi mi)"""
    if os.path.isfile(path):
        return [path], False
    out = []
    for root, dirs, files in os.walk(path):
        for f in files:
            out.append(os.path.join(root, f))
            if len(out) >= limit:
                return out, True
    return out, False


def lockers(paths):
    """Bu dosyaları kullanan işlemler (Restart Manager). -> [{"pid", "app", "type", "type_name", "service", "restartable"}]"""
    rm = ctypes.WinDLL("rstrtmgr")
    h = W.DWORD()
    key = ctypes.create_unicode_buffer(33)
    if rm.RmStartSession(ctypes.byref(h), 0, key) != 0:
        raise OSError("Restart Manager oturumu açılamadı")
    try:
        for i in range(0, len(paths), 500):
            chunk = paths[i:i + 500]
            arr = (W.LPCWSTR * len(chunk))(*chunk)
            if rm.RmRegisterResources(h, len(chunk), arr, 0, None, 0, None) != 0:
                raise OSError("dosyalar Restart Manager'a kaydedilemedi")
        needed, n, reasons = ctypes.c_uint(0), ctypes.c_uint(0), W.DWORD()
        info = None
        for _ in range(5):
            info = (_RM_PROCESS_INFO * max(1, needed.value))()
            n.value = len(info)
            rc = rm.RmGetList(h, ctypes.byref(needed), ctypes.byref(n), info, ctypes.byref(reasons))
            if rc == 0:
                break
            if rc != ERROR_MORE_DATA:
                raise OSError(f"kilit listesi alınamadı (hata {rc})")
        out = []
        for i in range(n.value):
            r = info[i]
            out.append({"pid": int(r.process.pid), "app": r.app, "type": int(r.type),
                        "type_name": APP_TYPES.get(int(r.type), str(r.type)), "service": r.service,
                        "restartable": bool(r.restartable)})
        return out
    finally:
        rm.RmEndSession(h)


# ---- silme
class _SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [("hwnd", W.HWND), ("wFunc", W.UINT), ("pFrom", W.LPCWSTR), ("pTo", W.LPCWSTR), ("fFlags", W.WORD),
                ("aborted", W.BOOL), ("mappings", W.LPVOID), ("title", W.LPCWSTR)]


FO_DELETE = 3
FOF_SILENT, FOF_NOCONFIRMATION, FOF_ALLOWUNDO, FOF_NOERRORUI = 0x4, 0x10, 0x40, 0x400


def has_recycle_bin(path):
    """Yalnızca yerel sabit sürücülerde Geri Dönüşüm Kutusu vardır (USB bellek / ağ sürücüsünde silme kalıcıdır)."""
    drive = os.path.splitdrive(os.path.abspath(path))[0]
    if not drive or drive.startswith("\\\\"):
        return False
    return ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") == 3          # DRIVE_FIXED


def to_recycle_bin(path, shop=None):
    """Dosyayı / klasörü Geri Dönüşüm Kutusu'na taşır. -> (ok, hata)"""
    if not has_recycle_bin(path):
        return False, "Bu sürücüde Geri Dönüşüm Kutusu yok; Gözcü burada silme yapmaz"
    op = _SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = os.path.abspath(path) + "\0"            # çift sıfırla biten liste (ctypes bir sıfır daha ekler)
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    rc = (shop or ctypes.windll.shell32.SHFileOperationW)(ctypes.byref(op))
    if rc != 0 or op.aborted:
        return False, f"Taşınamadı (hata {rc:#x}); dosya hâlâ kullanımda olabilir"
    if os.path.exists(path):
        return False, "Dosya hâlâ yerinde; bir program yeniden açmış olabilir"
    return True, ""


def is_reparse(path):
    """Yol bir yeniden ayrıştırma noktası mı (bağlantı noktası / junction, sembolik bağlantı, OneDrive yer tutucusu…)?
    Okunamıyorsa True döner: içine girilmez."""
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def walk_tree(path):
    """os.walk(topdown=True) gibi, ama yeniden ayrıştırma noktası olan klasörlere inmez. Python'un os.walk'u
    followlinks=False iken bile Windows bağlantı noktalarının (junction) içine girer; silme işlemlerinde bu,
    bağlantının gösterdiği başka bir klasörün içeriğinin silinmesi demektir. -> (kök, alt klasörler, dosyalar, bağlantılar)
    `bağlantılar`: içine girilmeyen klasör bağlantıları (bağlantının kendisi silinebilir, hedefine dokunulmaz)."""
    for root, dirs, files in os.walk(path, topdown=True):
        links = [d for d in dirs if is_reparse(os.path.join(root, d))]
        dirs[:] = [d for d in dirs if d not in links]
        yield root, dirs, files, links


def delete_on_reboot(path, move=None):
    """Windows açılırken kalıcı olarak silinmek üzere işaretler (yönetici gerekir). -> (ok, işaretlenen sayısı, hata)
    Klasör içindeki bağlantı noktalarının yalnızca kendisi işaretlenir; gösterdikleri klasörün içeriğine dokunulmaz."""
    move = move or ctypes.windll.kernel32.MoveFileExW
    items = []
    if os.path.isdir(path) and not is_reparse(path):
        levels = []
        for root, dirs, files, links in walk_tree(path):
            levels.append([os.path.join(root, n) for n in files + links + dirs])
            if sum(map(len, levels)) > MAX_REBOOT_ITEMS:
                return False, 0, f"Klasörde çok fazla öğe var (>{MAX_REBOOT_ITEMS})"
        for level in reversed(levels):                                   # önce derindekiler, sonra boşalan klasörler
            items += level
    items.append(path)
    done = 0
    for it in items:
        if move(it, None, 4):                                          # MOVEFILE_DELAY_UNTIL_REBOOT
            done += 1
        elif done == 0:
            return False, 0, "İşaretlenemedi; Gözcü'nün yönetici olarak çalışması gerekir"
    return True, done, ""
