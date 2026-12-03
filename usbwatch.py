"""
Gözcü - USB cihazları: yeni klavye uyarısı ve USB bellek olayları.

Klavye taklidi yapan saldırı cihazları (USB bellek ya da kablo görünümlü "BadUSB") bilgisayara klavye olarak tanıtılır
ve saniyeler içinde komut yazar. Bu yüzden daha önce hiç görülmemiş bir klavye takılınca uyarı verilir. Klavyeler
Windows'un ham giriş listesinden okunur (yönetici gerekmez); USB bellekler takıldığında olay kaydı düşülür.
"""
import ctypes
import json
import os
import re
import threading
import time
from ctypes import wintypes as W

RIM_TYPEKEYBOARD = 1
RIDI_DEVICENAME = 0x20000007
VIDPID_RE = re.compile(r"VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&MI_([0-9A-F]{2}))?", re.I)
# Gerçek bir donanım olmayan klavyeler: Uzak Masaüstü ve sanal makine bağlantılarının sanal klavyesi
VIRTUAL = ("root#rdp_kbd", "root#vmbus", "terminpt", "vmbus#")


def keyboard_id(devname):
    """Ham giriş aygıt adından kalıcı kimlik. USB/Bluetooth: üretici+ürün kodu (porttan bağımsız); diğerleri: aygıt yolu."""
    s = str(devname or "")
    low = s.lower()
    if any(v in low for v in VIRTUAL):
        return ""
    m = VIDPID_RE.search(s)
    if m:
        return f"VID_{m.group(1).upper()} PID_{m.group(2).upper()}"
    parts = re.sub(r"^[\\?]+", "", s).split("#")          # "\\?\" önekini at
    return "#".join(parts[:2]).upper() if len(parts) >= 2 else s.upper()


def keyboards():
    """Bağlı klavyelerin kimlikleri: {kimlik: aygıt adı}"""
    u = ctypes.WinDLL("user32")

    class RAWINPUTDEVICELIST(ctypes.Structure):
        _fields_ = [("hDevice", W.HANDLE), ("dwType", W.DWORD)]
    n = ctypes.c_uint(0)
    size = ctypes.sizeof(RAWINPUTDEVICELIST)
    if u.GetRawInputDeviceList(None, ctypes.byref(n), size) != 0:
        return {}
    arr = (RAWINPUTDEVICELIST * max(1, n.value))()
    got = u.GetRawInputDeviceList(arr, ctypes.byref(n), size)
    if got in (-1, 0xFFFFFFFF):
        return {}
    out = {}
    u.GetRawInputDeviceInfoW.argtypes = [W.HANDLE, W.UINT, W.LPVOID, ctypes.POINTER(W.UINT)]
    for i in range(int(got)):
        if arr[i].dwType != RIM_TYPEKEYBOARD:
            continue
        ln = W.UINT(0)
        u.GetRawInputDeviceInfoW(arr[i].hDevice, RIDI_DEVICENAME, None, ctypes.byref(ln))
        buf = ctypes.create_unicode_buffer(ln.value + 1)
        if u.GetRawInputDeviceInfoW(arr[i].hDevice, RIDI_DEVICENAME, buf, ctypes.byref(ln)) in (-1, 0xFFFFFFFF):
            continue
        kid = keyboard_id(buf.value)
        if kid:
            out[kid] = buf.value
    return out


def removable_drives(partitions):
    """psutil.disk_partitions() sonucundan çıkarılabilir sürücüler: {sürücü: {"label", "serial", "fs"}}"""
    out = {}
    k32 = ctypes.windll.kernel32
    for p in partitions:
        if "removable" not in (p.opts or ""):
            continue
        root = p.mountpoint
        label = ctypes.create_unicode_buffer(261)
        serial = W.DWORD()
        fs = ctypes.create_unicode_buffer(261)
        ok = k32.GetVolumeInformationW(root, label, 261, ctypes.byref(serial), None, None, fs, 261)
        out[root] = {"label": label.value if ok else "", "serial": f"{serial.value:08X}" if ok else "", "fs": fs.value if ok else p.fstype}
    return out


class UsbWatch:
    """Bilinen klavyeleri (kalıcı) ve takılı USB bellekleri izler."""

    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.known, self.seeded, self.drives = {}, False, {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.known = {str(k): v for k, v in (d.get("keyboards") or {}).items() if isinstance(v, dict)}
            self.seeded = bool(d.get("seeded"))
        except (OSError, ValueError, AttributeError, TypeError):
            pass

    def save(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"keyboards": self.known, "seeded": self.seeded}, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def check(self, kbds, drives):
        """-> (uyarılar [(anahtar, düzey, ileti)], olaylar [(düzey, ileti)])"""
        now = self.clock()
        alerts, events = [], []
        dirty = False
        with self.lock:
            for kid, name in kbds.items():
                k = self.known.get(kid)
                if k is None:
                    self.known[kid] = {"first": now, "last": now, "name": name[:200]}
                    dirty = True
                    if self.seeded:
                        alerts.append((("usb", "kbd", kid), "warn",
                                       f"Yeni bir klavye bağlandı ({kid}; daha önce hiç görülmemişti). Az önce bir klavye, fare "
                                       f"alıcısı ya da benzeri bir cihaz takmadıysanız (örneğin bir USB bellek ya da kablo taktıysanız) "
                                       f"bu, klavye taklidi yapıp komut yazan bir saldırı cihazı (BadUSB) olabilir: hemen çıkarın."))
                else:
                    k["last"] = now
            if not self.seeded and kbds:
                # ilk çalıştırma: takılı klavyeler referans. Liste boşsa (Uzak Masaüstü oturumu, API hatası) referans
                # alınmaz; yoksa sonradan görülen her gerçek klavye "yeni" diye uyarı üretirdi.
                self.seeded, dirty = True, True
            for root, info in drives.items():
                if root not in self.drives:
                    size = f" · {info['fs']}" if info.get("fs") else ""
                    events.append(("info", f"USB bellek takıldı: {root} {info.get('label') or '(etiketsiz)'}{size}"))
            for root in set(self.drives) - set(drives):
                events.append(("info", f"USB bellek çıkarıldı: {root} {self.drives[root].get('label') or ''}".rstrip()))
            self.drives = dict(drives)
        if dirty:
            self.save()
        return alerts, events

    def summary(self):
        with self.lock:
            return {"keyboards": [{"id": k, **v} for k, v in sorted(self.known.items(), key=lambda kv: -kv[1].get("last", 0))],
                    "drives": [{"root": r, **i} for r, i in self.drives.items()]}
