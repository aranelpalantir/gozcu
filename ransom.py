"""
Gözcü - fidye yazılımı erken uyarısı.

Kişisel klasörler (Belgeler, Masaüstü, Resimler, Videolar, Müzik, İndirilenler; OneDrive'a taşınmışsa oradaki yerleri)
Windows'un klasör değişikliği bildirimiyle (ReadDirectoryChangesW) izlenir. Dosya içeriği okunmaz. Son 60 saniyede:

  - belgelerin uzantısı topluca değişiyorsa (rapor.docx -> rapor.docx.kilitli)               -> yüksek öncelik
  - klasörlere fidye notu bırakılıyorsa (README_DECRYPT.txt, HOW_TO_RECOVER...)            -> yüksek öncelik
  - belgeler silinirken aynı anda tanımadık uzantılı dosyalar oluşuyorsa (şifreli kopyalar)   -> yüksek öncelik
  - çok sayıda belge değiştiriliyorsa ya da değişiklikler izlenemeyecek kadar hızlıysa       -> uyarı

Klasör bildirimleri işlemi söylemez; sorumlu işlem, değişen dosyaları o an tutan programlardan (Restart Manager) ya da
en çok disk kullanan programdan tahmin edilir (sysdash.py). İsteğe bağlı otomatik askıya alma varsayılan olarak kapalıdır.

Tuzak (yem) dosyalar (Ayarlar'dan açılırsa; varsayılan kapalı): izlenen her kişisel klasörün köküne, gizli + sistem öznitelikli ve
adı sıralamada başa / sona düşen birer zararsız belge konur. Hiçbir kullanıcı bunlarla uğraşmaz; fidye yazılımı ise klasörü
adıyla sırayla gezip hepsini şifreler. Yem değiştirilirse, yeniden adlandırılırsa ya da silinirse tek başına yüksek öncelikli uyarıdır.
Yemlerin okunması (yedekleme / eşitleme programları) hiçbir olay üretmez: yalnızca içerik ya da ad / varlık değişimi izlenir.
Gözcü yalnızca kendi kaydındaki, içeriği hâlâ kendi yazdığı dosyaları siler.
"""
import ctypes
import hashlib
import json
import os
import re
import secrets
import threading
import time
import winreg
from collections import deque
from ctypes import wintypes as W

WINDOW = 60
EXT_CHANGE_HIGH = 20          # 60 sn'de uzantısı değişen belge
NOTE_HIGH = 3                 # 60 sn'de oluşan fidye notu
SWAP_HIGH = 20                # 60 sn'de silinen belge + adı eşleşen tanımadık uzantılı yeni dosya
OVERFLOW_WARN = 3             # 60 sn'de bildirim arabelleğinin taşma sayısı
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
    """Son WINDOW saniyedeki dosya olaylarından örüntü çıkarır. Yalnızca sayar; dosya içeriğine bakmaz.

    Gündelik toplu işlemler bilerek dışarıda tutulur:
      - .jpg -> .jpeg gibi bir belge uzantısından ötekine yeniden adlandırma sayılmaz;
      - yeni oluşturulan dosyanın ardından gelen "değişti" olayı sayılmaz (kopyalama, arşiv açma, fotoğraf aktarma);
      - "silinen belge + tanımadık uzantılı yeni dosya" yalnızca adlar eşleşiyorsa sayılır (rapor.docx -> rapor.docx.xyz);
      - fidye notu yalnızca aynı adla en az üç ayrı klasörde belirirse sayılır.
    """

    def __init__(self, window=WINDOW, clock=time.time):
        self.window, self.clock = window, clock
        self.lock = threading.Lock()
        self.ext_changes = deque()     # (t, eski yol, yeni yol)
        self.notes = deque()           # (t, yol)
        self.removed_docs = deque()    # (t, yol)
        self.added_odd = deque()       # (t, yol)  tanımadık uzantılı yeni dosya
        self.modified = deque()        # (t, yol)
        self.overflows = deque()       # (t,) bildirim arabelleği taştı: olaylar yetişemeyecek kadar hızlı
        self.created = {}              # yol -> t  (pencere içinde oluşturulanlar)
        self.recent = deque(maxlen=50)  # son değişen belge yolları (sorumluyu bulmak için)
        self._old = {}                 # izleyici (iş parçacığı) -> yeniden adlandırmanın eski adı

    def _trim(self, now):
        lo = now - self.window
        for q in (self.ext_changes, self.notes, self.removed_docs, self.added_odd, self.modified, self.overflows):
            while q and q[0][0] < lo:
                q.popleft()
        if len(self.created) > 2000 or (self.created and now - min(self.created.values()) > 2 * self.window):
            self.created = {p: t for p, t in self.created.items() if t >= lo}

    def feed(self, action, path, t=None, src=None):
        """action: 0 arabellek taştı, 1 eklendi, 2 silindi, 3 değişti, 4 yeniden adlandırma (eski ad), 5 (yeni ad).
        src: olayın geldiği izleyici; eski/yeni ad çiftleri izleyici başına eşleştirilir (varsayılan: çağıran iş parçacığı)."""
        t = t or self.clock()
        src = threading.get_ident() if src is None else src
        with self.lock:
            if action == 0:
                self.overflows.append((t, path))
                return
            if skipped(path):
                if action == 4:
                    self._old.pop(src, None)
                return
            if action == 4:
                self._old[src] = path
                return
            if action == 5:
                old = self._old.pop(src, None)
                if old and is_doc(old):
                    new_ext, old_ext = ext_of(path), ext_of(old)
                    # belge uzantısından başka bir belge uzantısına (jpg -> jpeg) ya da geçici ada geçiş olağandır
                    if (new_ext != old_ext and new_ext not in BENIGN_EXTS and new_ext not in DOC_EXTS
                            and not os.path.basename(path).startswith("~")):
                        self.ext_changes.append((t, old, path))
                        self.recent.append(path)
                if is_note(path):
                    self.notes.append((t, path))
                return
            if action == 1:
                self.created[path] = t
                if is_note(path):
                    self.notes.append((t, path))
                elif not is_doc(path) and ext_of(path) not in BENIGN_EXTS and ext_of(path):
                    self.added_odd.append((t, path))
            elif action == 2 and is_doc(path):
                self.removed_docs.append((t, path))
            elif action == 3 and is_doc(path):
                if t - self.created.get(path, -1e18) <= self.window:
                    return                    # yeni oluşturulan dosyanın ilk yazımı: kopyalama / arşiv açma
                if not self.modified or self.modified[-1][1] != path:
                    self.modified.append((t, path))
                self.recent.append(path)

    def _swaps(self):
        """Silinen belgelerle adı eşleşen, tanımadık uzantılı yeni dosyalar (şifreli kopyalar)."""
        gone_full, gone_stem = set(), set()
        for _, p in self.removed_docs:
            d, base = os.path.split(p.lower())
            gone_full.add((d, base))
            gone_stem.add((d, os.path.splitext(base)[0]))
        out = []
        for _, p in self.added_odd:
            d, base = os.path.split(p.lower())
            stem = os.path.splitext(base)[0]
            if (d, stem) in gone_full or (d, stem) in gone_stem:
                out.append(p)
        return out

    def verdict(self, now=None):
        """-> None ya da {"level", "kind", "count", "examples", "text"}"""
        now = now or self.clock()
        with self.lock:
            self._trim(now)
            if len(self.ext_changes) >= EXT_CHANGE_HIGH:
                ex = [f"{os.path.basename(o)} → {os.path.basename(n)}" for _, o, n in list(self.ext_changes)[-3:]]
                return {"level": "high", "kind": "ext", "count": len(self.ext_changes), "examples": ex,
                        "text": f"Son {self.window} saniyede {len(self.ext_changes)} belgenin uzantısı değişti"}
            dirs = {}
            for _, p in self.notes:
                dirs.setdefault(os.path.basename(p).lower(), set()).add(os.path.dirname(p).lower())
            name, where = max(dirs.items(), key=lambda kv: len(kv[1]), default=("", set()))
            if len(where) >= NOTE_HIGH:
                return {"level": "high", "kind": "note", "count": len(where), "examples": [name],
                        "text": f"{len(where)} ayrı klasöre aynı adla fidye notuna benzeyen bir dosya bırakıldı"}
            swaps = self._swaps()
            if len(swaps) >= SWAP_HIGH:
                ex = [os.path.basename(p) for p in swaps[-3:]]
                return {"level": "high", "kind": "swap", "count": len(swaps), "examples": ex,
                        "text": f"Son {self.window} saniyede {len(swaps)} belge silindi ve yerlerine tanımadık uzantılı "
                                f"kopyaları oluştu"}
            distinct = len({p for _, p in self.modified})
            if distinct >= MASS_MOD_WARN:
                ex = [os.path.basename(p) for _, p in list(self.modified)[-3:]]
                return {"level": "warn", "kind": "mass", "count": distinct, "examples": ex,
                        "text": f"Son {self.window} saniyede {distinct} belge değiştirildi"}
            if len(self.overflows) >= OVERFLOW_WARN:
                where = sorted({os.path.basename(p) or p for _, p in self.overflows})
                return {"level": "warn", "kind": "overflow", "count": len(self.overflows), "examples": where[:3],
                        "text": "Kişisel klasörlerde tek tek izlenemeyecek kadar hızlı ve çok sayıda dosya değişiyor"}
        return None

    def note_recent(self, path):
        """Sorumlu işlemi aramak için bir yolu (ör. tetiklenen yem dosyası) son değişenlere ekler."""
        with self.lock:
            self.recent.append(path)

    def recent_paths(self, n=20):
        with self.lock:
            return [p for p in list(self.recent)[-n:] if os.path.exists(p)]

    def reset(self):
        with self.lock:
            for q in (self.ext_changes, self.notes, self.removed_docs, self.added_odd, self.modified, self.overflows):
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
                if got.value == 0:          # arabellek taştı: olaylar okunamayacak kadar hızlı geliyor
                    self.overflows += 1
                    try:
                        self.callback(0, self.path)      # bu da bir sinyaldir (toplu şifreleme tam olarak böyle görünür)
                    except Exception:
                        pass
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


# ---- Tuzak (yem) dosyalar
DECOY_NAMES = ("!!_gozcu-yem-bas.docx", "zzzz_gozcu-yem-son.xlsx")      # klasör sıralamasında başa ve sona düşer
DECOY_MARK = "GOZCU-YEM-DOSYASI v1"
_DECOY_NAME_RE = re.compile(r"^(?:!!_gozcu-yem-bas\.docx|zzzz_gozcu-yem-son\.xlsx)$", re.I)
FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM = 0x80, 0x2, 0x4


def decoy_content(token):
    """Zararsız düz metin; içinde Gözcü'ye ait olduğunu söyleyen satır ve bu dosyaya özel rastgele bir belirteç bulunur."""
    return (f"{DECOY_MARK}\r\n"
            "Bu dosya Gozcu tarafindan fidye yazilimi tespiti icin birakilmis zararsiz bir yemdir (gizli sistem dosyasi).\r\n"
            "Silmeyin ya da degistirmeyin: bu dosyaya dokunulursa Gozcu uyari verir. Gozcu ayarlarindan kapatinca kendisi siler.\r\n"
            f"{token}\r\n").encode("utf-8")


def is_decoy_name(path):
    return bool(_DECOY_NAME_RE.match(os.path.basename(str(path))))


def _set_attrs(path, attrs):
    ctypes.windll.kernel32.SetFileAttributesW(str(path), attrs)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _read_if_small(path):
    try:
        if os.path.getsize(path) > 4096:
            return None
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


class Decoys:
    """Yem dosyaların kaydı (APP_DIR/decoys.json) ve kontrolü. Dosya sistemi dışında hiçbir şeye dokunmaz;
    öznitelik ayarı (set_attrs) testlerde değiştirilebilir."""

    def __init__(self, store_path, set_attrs=_set_attrs, clock=time.time):
        self.store, self.set_attrs, self.clock = store_path, set_attrs, clock
        self.lock = threading.Lock()
        self.recs = {}            # normcase(yol) -> {"path","sha","size","mtime","t","tripped"}
        self.load()

    # ---- kayıt
    def load(self):
        try:
            with open(self.store, "r", encoding="utf-8") as f:
                d = json.load(f)
            recs = d.get("files") if isinstance(d, dict) else None
            self.recs = {os.path.normcase(r["path"]): r for r in recs if isinstance(r, dict) and isinstance(r.get("path"), str)
                         and isinstance(r.get("sha"), str)} if isinstance(recs, list) else {}
        except (OSError, ValueError, KeyError, TypeError):
            self.recs = {}

    def save(self):
        tmp = self.store + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"files": list(self.recs.values())}, f, ensure_ascii=False)
            os.replace(tmp, self.store)
        except OSError:
            pass

    # ---- kurma / kaldırma
    def _ours(self, rec, folders):
        """Kaydın gerçekten Gözcü'nün yem dosyası olduğunu doğrular: ad kalıbı, izlenen klasörün kökü, içerik işareti ve karma.
        (Kayıt dosyası bozulmuş / elle değiştirilmiş olabilir; Gözcü bu kayıtla başka bir dosyayı silmemeli.)"""
        p = rec["path"]
        if not is_decoy_name(p) or os.path.normcase(os.path.dirname(p)) not in {os.path.normcase(f) for f in folders}:
            return False
        data = _read_if_small(p)
        return data is not None and data.startswith(DECOY_MARK.encode()) and _sha(data) == rec["sha"]

    def lay(self, folders):
        """Her klasörün köküne eksik yemleri koyar. -> (konan, hata)"""
        laid = errors = 0
        with self.lock:
            for folder in folders:
                for name in DECOY_NAMES:
                    p = os.path.join(folder, name)
                    key = os.path.normcase(p)
                    rec = self.recs.get(key)
                    if rec and not rec.get("tripped") and os.path.exists(p):
                        continue
                    if os.path.exists(p):
                        if rec and self._ours(rec, [folder]):      # tetiklenmiş ama içeriği hâlâ bizimki: yeniden silahlan
                            rec.pop("tripped", None)
                        continue                                    # başka birinin aynı adlı dosyası: dokunma
                    data = decoy_content(secrets.token_hex(16))
                    try:
                        with open(p, "xb") as f:
                            f.write(data)
                        self.set_attrs(p, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)
                        st = os.stat(p)
                    except OSError:
                        errors += 1
                        continue
                    self.recs[key] = {"path": p, "sha": _sha(data), "size": st.st_size, "mtime": st.st_mtime_ns, "t": self.clock()}
                    laid += 1
            self.save()
        return laid, errors

    def remove_all(self, folders):
        """Yalnızca kendi kaydındaki ve içeriği hâlâ kendi yazdığı yemleri siler. -> (silinen, bırakılan yollar)"""
        removed, kept = 0, []
        with self.lock:
            for key, rec in list(self.recs.items()):
                p = rec["path"]
                if not os.path.exists(p):
                    del self.recs[key]
                    continue
                if self._ours(rec, folders):
                    try:
                        self.set_attrs(p, FILE_ATTRIBUTE_NORMAL)
                        os.remove(p)
                        removed += 1
                        del self.recs[key]
                    except OSError:
                        kept.append(p)
                else:
                    kept.append(p)          # içeriği değişmiş ya da klasör artık izlenmiyor: Gözcü'nün sayılmaz, dokunulmaz
                    del self.recs[key]
            self.save()
        return removed, kept

    # ---- kontrol
    def check(self):
        """Yemleri denetler. Yalnızca YAZMA / ad değişimi / silme fark edilir (okuma iz bırakmaz). Daha önce bildirilmemiş
        tetiklenmeleri döndürür: [{"path","reason"}]."""
        out = []
        with self.lock:
            for rec in self.recs.values():
                if rec.get("tripped"):
                    continue
                p = rec["path"]
                try:
                    st = os.stat(p)
                except OSError:
                    reason = "silindi ya da yeniden adlandırıldı"
                else:
                    if (st.st_size, st.st_mtime_ns) == (rec.get("size"), rec.get("mtime")):
                        continue
                    data = _read_if_small(p)
                    if data is not None and _sha(data) == rec["sha"]:
                        rec["size"], rec["mtime"] = st.st_size, st.st_mtime_ns      # yalnızca zaman damgası dokunuldu: içerik aynı
                        continue
                    reason = "içeriği değiştirildi"
                rec["tripped"] = {"reason": reason, "t": self.clock()}
                out.append({"path": p, "reason": reason})
            if out:
                self.save()
        return out

    def status(self):
        with self.lock:
            return {"count": len(self.recs), "tripped": sum(1 for r in self.recs.values() if r.get("tripped"))}
