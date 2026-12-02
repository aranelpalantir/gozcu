"""
Gözcü - fidye yazılımı erken uyarısı.

Kişisel klasörler (Belgeler, Masaüstü, Resimler, Videolar, Müzik, İndirilenler; OneDrive'a taşınmışsa oradaki yerleri)
Windows'un klasör değişikliği bildirimiyle (ReadDirectoryChangesW) izlenir. Dosya içeriği okunmaz. Son 60 saniyede:

  - belgelerin uzantısı topluca değişiyorsa (rapor.docx -> rapor.docx.kilitli)               -> yüksek öncelik
  - klasörlere fidye notu bırakılıyorsa (README_DECRYPT.txt, HOW_TO_RECOVER...)            -> yüksek öncelik
  - belgeler silinirken aynı anda tanımadık uzantılı dosyalar oluşuyorsa (şifreli kopyalar)   -> yüksek öncelik
  - çok sayıda belge değiştiriliyorsa                                                       -> uyarı

Klasör bildirimleri işlemi söylemez; sorumlu işlem, değişen dosyaları o an tutan programlardan (Restart Manager) ya da
en çok disk kullanan programdan tahmin edilir (sysdash.py). İsteğe bağlı otomatik askıya alma varsayılan olarak kapalıdır.
"""
import ctypes
import os
import re
import threading
import time
import winreg
from collections import deque
from ctypes import wintypes as W

WINDOW = 60
EXT_CHANGE_HIGH = 20          # 60 sn'de uzantısı değişen belge
NOTE_HIGH = 3                 # 60 sn'de oluşan fidye notu
SWAP_HIGH = 40                # 60 sn'de silinen belge VE oluşan tanımadık uzantılı dosya
MASS_MOD_WARN = 150           # 60 sn'de değiştirilen farklı belge

DOC_EXTS = {".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".txt", ".rtf", ".odt", ".ods",
            ".odp", ".csv", ".md", ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".heic", ".webp", ".psd",
            ".raw", ".cr2", ".nef", ".mp3", ".wav", ".flac", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".zip", ".rar",
            ".7z", ".pst", ".ost", ".mdb", ".accdb", ".sqlite", ".db", ".dwg", ".dxf", ".ai", ".indd", ".key", ".pages"}
# Kaydetme sırasında programların kullandığı geçici adlar (Office, tarayıcı indirmeleri, düzenleyiciler)
BENIGN_EXTS = {".tmp", ".temp", ".bak", ".old", ".part", ".crdownload", ".partial", ".download", ".swp", ".~tmp", ".lock",
               ".laccdb", ".ldb", ".backup", ".orig"}
SKIP_DIRS = ("\\.git\\", "\\node_modules\\", "\\.venv\\", "\\venv\\", "\\__pycache__\\", "\\appdata\\", "\\$recycle.bin\\",
             "\\.vs\\", "\\bin\\", "\\obj\\", "\\.idea\\", "\\.cache\\", "\\target\\", "\\dist\\", "\\build\\")
NOTE_RE = re.compile(r"(decrypt|recover|restore|ransom|readme.*(lock|crypt|file)|how[_\- ]?to|!!!|_readme|unlock|"
                     r"your[_\- ]?files|files[_\- ]?encrypted|help[_\- ]?(me|instructions))", re.I)
NOTE_EXTS = {".txt", ".html", ".htm", ".hta", ".url", ".rtf"}


def ext_of(path):
    base = os.path.basename(path).lower()
    return os.path.splitext(base)[1]


def skipped(path):
    p = path.lower().replace("/", "\\")
    return any(s in p for s in SKIP_DIRS)


def is_doc(path):
    return ext_of(path) in DOC_EXTS


def is_note(path):
    base = os.path.basename(path)
    return ext_of(path) in NOTE_EXTS and bool(NOTE_RE.search(base))


class Detector:
    """Son WINDOW saniyedeki dosya olaylarından örüntü çıkarır. Yalnızca sayar; dosya içeriğine bakmaz."""

    def __init__(self, window=WINDOW, clock=time.time):
        self.window, self.clock = window, clock
        self.lock = threading.Lock()
        self.ext_changes = deque()     # (t, eski yol, yeni yol)
        self.notes = deque()           # (t, yol)
        self.removed_docs = deque()    # (t, yol)
        self.added_odd = deque()       # (t, yol)  tanımadık uzantılı yeni dosya
        self.modified = deque()        # (t, yol)
        self.recent = deque(maxlen=50)  # son değişen belge yolları (sorumluyu bulmak için)
        self._old = None               # yeniden adlandırmanın eski adı

    def _trim(self, now):
        lo = now - self.window
        for q in (self.ext_changes, self.notes, self.removed_docs, self.added_odd, self.modified):
            while q and q[0][0] < lo:
                q.popleft()

    def feed(self, action, path, t=None):
        """action: 1 eklendi, 2 silindi, 3 değişti, 4 yeniden adlandırma (eski ad), 5 yeniden adlandırma (yeni ad)"""
        t = t or self.clock()
        if skipped(path):
            if action == 4:
                self._old = None
            return
        with self.lock:
            if action == 4:
                self._old = path
                return
            if action == 5:
                old, self._old = self._old, None
                if old and is_doc(old):
                    new_ext, old_ext = ext_of(path), ext_of(old)
                    if new_ext != old_ext and new_ext not in BENIGN_EXTS and not os.path.basename(path).startswith("~"):
                        self.ext_changes.append((t, old, path))
                        self.recent.append(path)
                if is_note(path):
                    self.notes.append((t, path))
                return
            if action == 1:
                if is_note(path):
                    self.notes.append((t, path))
                elif not is_doc(path) and ext_of(path) not in BENIGN_EXTS and ext_of(path):
                    self.added_odd.append((t, path))
                    self.recent.append(path)
            elif action == 2 and is_doc(path):
                self.removed_docs.append((t, path))
            elif action == 3 and is_doc(path):
                if not self.modified or self.modified[-1][1] != path:
                    self.modified.append((t, path))
                self.recent.append(path)

    def verdict(self, now=None):
        """-> None ya da {"level", "kind", "count", "examples", "text"}"""
        now = now or self.clock()
        with self.lock:
            self._trim(now)
            if len(self.ext_changes) >= EXT_CHANGE_HIGH:
                ex = [f"{os.path.basename(o)} → {os.path.basename(n)}" for _, o, n in list(self.ext_changes)[-3:]]
                return {"level": "high", "kind": "ext", "count": len(self.ext_changes), "examples": ex,
                        "text": f"Son {self.window} saniyede {len(self.ext_changes)} belgenin uzantısı değişti"}
            if len(self.notes) >= NOTE_HIGH:
                ex = [os.path.basename(p) for _, p in list(self.notes)[-3:]]
                return {"level": "high", "kind": "note", "count": len(self.notes), "examples": ex,
                        "text": f"Klasörlere fidye notuna benzeyen {len(self.notes)} dosya bırakıldı"}
            if len(self.removed_docs) >= SWAP_HIGH and len(self.added_odd) >= SWAP_HIGH:
                ex = [os.path.basename(p) for _, p in list(self.added_odd)[-3:]]
                return {"level": "high", "kind": "swap", "count": len(self.removed_docs), "examples": ex,
                        "text": f"Son {self.window} saniyede {len(self.removed_docs)} belge silindi ve yerine "
                                f"{len(self.added_odd)} tanımadık uzantılı dosya oluştu"}
            distinct = len({p for _, p in self.modified})
            if distinct >= MASS_MOD_WARN:
                ex = [os.path.basename(p) for _, p in list(self.modified)[-3:]]
                return {"level": "warn", "kind": "mass", "count": distinct, "examples": ex,
                        "text": f"Son {self.window} saniyede {distinct} belge değiştirildi"}
        return None

    def recent_paths(self, n=20):
        with self.lock:
            return [p for p in list(self.recent)[-n:] if os.path.exists(p)]

    def reset(self):
        with self.lock:
            for q in (self.ext_changes, self.notes, self.removed_docs, self.added_odd, self.modified):
                q.clear()


# ---- izlenecek klasörler
SHELL_FOLDERS = {"Personal": "Belgeler", "Desktop": "Masaüstü", "My Pictures": "Resimler", "My Video": "Videolar",
                 "My Music": "Müzik", "{374DE290-123F-4565-9164-39C4925E467B}": "İndirilenler"}


def user_folders():
    """Kullanıcının kişisel klasörleri (OneDrive'a taşınmışsa gerçek yerleri). -> [(ad, yol)]; iç içe olanlar tekilleşir."""
    out = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            for val, label in SHELL_FOLDERS.items():
                try:
                    p = os.path.expandvars(winreg.QueryValueEx(k, val)[0])
                except OSError:
                    continue
                if os.path.isdir(p):
                    out.append((label, os.path.normpath(p)))
    except OSError:
        pass
    if not out:
        home = os.path.expanduser("~")
        for sub, label in (("Documents", "Belgeler"), ("Desktop", "Masaüstü"), ("Pictures", "Resimler"), ("Downloads", "İndirilenler")):
            p = os.path.join(home, sub)
            if os.path.isdir(p):
                out.append((label, p))
    out.sort(key=lambda x: len(x[1]))
    uniq = []
    for label, p in out:
        low = os.path.normcase(p)
        if not any(low == os.path.normcase(q) or low.startswith(os.path.normcase(q) + "\\") for _, q in uniq):
            uniq.append((label, p))
    return uniq


# ---- klasör bildirimi (ReadDirectoryChangesW)
FILE_LIST_DIRECTORY = 0x1
FILE_SHARE_ALL = 0x7
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
NOTIFY = 0x1 | 0x10           # FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE
INVALID = ctypes.c_void_p(-1).value


def parse_notify(buf, n):
    """FILE_NOTIFY_INFORMATION kayıtları -> [(action, göreli yol)]"""
    out, off = [], 0
    raw = bytes(buf[:n])
    while off + 12 <= len(raw):
        nxt, action, ln = int.from_bytes(raw[off:off + 4], "little"), int.from_bytes(raw[off + 4:off + 8], "little"), \
            int.from_bytes(raw[off + 8:off + 12], "little")
        name = raw[off + 12:off + 12 + ln].decode("utf-16-le", "replace")
        out.append((action, name))
        if not nxt:
            break
        off += nxt
    return out


class FolderWatch(threading.Thread):
    """Bir klasörü alt klasörleriyle izler; her olayı callback(action, tam yol) ile bildirir."""

    def __init__(self, path, callback):
        super().__init__(daemon=True)
        self.path, self.callback = path, callback
        self.handle = None
        self.status = "başlatılıyor"
        self.overflows = 0
        self.stop_flag = False

    def run(self):
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = W.HANDLE
        k32.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
        k32.ReadDirectoryChangesW.argtypes = [W.HANDLE, W.LPVOID, W.DWORD, W.BOOL, W.DWORD, ctypes.POINTER(W.DWORD), W.LPVOID, W.LPVOID]
        h = k32.CreateFileW(self.path, FILE_LIST_DIRECTORY, FILE_SHARE_ALL, None, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, None)
        if not h or h == INVALID:
            self.status = f"açılamadı (hata {ctypes.get_last_error()})"
            return
        self.handle = h
        self.status = "ok"
        buf = ctypes.create_string_buffer(64 * 1024)
        got = W.DWORD()
        try:
            while not self.stop_flag:
                if not k32.ReadDirectoryChangesW(h, buf, len(buf), True, NOTIFY, ctypes.byref(got), None, None):
                    if self.stop_flag:
                        break
                    self.status = f"okuma hatası ({ctypes.get_last_error()})"
                    time.sleep(5)
                    continue
                if got.value == 0:          # arabellek taştı: çok yoğun değişiklik
                    self.overflows += 1
                    continue
                for action, rel in parse_notify(buf, got.value):
                    try:
                        self.callback(action, os.path.join(self.path, rel))
                    except Exception:
                        pass
        finally:
            k32.CloseHandle(h)

    def stop(self):
        self.stop_flag = True
        if self.handle:
            ctypes.windll.kernel32.CancelIoEx(W.HANDLE(self.handle), None)
