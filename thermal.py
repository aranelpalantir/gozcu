"""
Gözcü - ısı ve güç izleme.

Windows performans sayaçlarından (PDH, ctypes; yönetici gerekmez) düzenli aralıklarla okur:
  - işlemcinin gerçek performansı (% taban frekans) ve frekansı,
  - "% Performance Limit": donanım yazılımının (ısı/güç) işlemciye koyduğu sınır,
  - ACPI ısı bölgesi sıcaklığı ve pasif soğutma sınırı (bilgisayar bildiriyorsa).
Ölçümler APP_DIR/thermal.jsonl dosyasına her seferinde diske zorlanarak (fsync) yazılır; böylece ani bir
kapanmadan sonra kapanmadan hemen önceki durum görülebilir. Açılışta ve düzenli aralıklarla olay günlüğündeki
beklenmeyen kapanmalar (Kernel-Power 41) okunur ve her biri kapanmadan önceki son ölçümle eşleştirilir.

Sayaç adları İngilizce verilir (PdhAddEnglishCounterW), bu yüzden Türkçe Windows'ta da çalışır.
"""
import os
import json
import time
import ctypes
import threading
import traceback
from ctypes import wintypes
from collections import deque

SAMPLE_SECS = 20                 # ölçüm aralığı
KEEP_DAYS = 7                    # thermal.jsonl'de tutulan geçmiş
UI_HOURS = 6                     # panelde gösterilen geçmiş
CRASH_DAYS = 14                  # listelenen ani kapanmalar
CRASH_CHECK_SECS = 30 * 60

TEMP_WARN, TEMP_HIGH = 88.0, 95.0
LIMIT_WARN = 90                  # % Performance Limit bunun altındaysa kısılma var sayılır

# ---------------------------------------------------------------------------
# PDH (Performance Data Helper) - ctypes
# ---------------------------------------------------------------------------
PDH_FMT_DOUBLE = 0x00000200
PDH_FMT_NOCAP100 = 0x00008000
PDH_MORE_DATA = 0x800007D2


class _FmtValue(ctypes.Structure):
    # DWORD CStatus + union(... double ...): ctypes double hizalamasıyla 16 bayt (x64 ve x86)
    _fields_ = [("CStatus", wintypes.DWORD), ("doubleValue", ctypes.c_double)]


class _FmtItem(ctypes.Structure):
    _fields_ = [("szName", wintypes.LPWSTR), ("FmtValue", _FmtValue)]


_pdh = ctypes.WinDLL("pdh")
_pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
_pdh.PdhOpenQueryW.restype = wintypes.DWORD
_pdh.PdhAddEnglishCounterW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
_pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
_pdh.PdhCollectQueryData.argtypes = [ctypes.c_void_p]
_pdh.PdhCollectQueryData.restype = wintypes.DWORD
_pdh.PdhGetFormattedCounterValue.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(_FmtValue)]
_pdh.PdhGetFormattedCounterValue.restype = wintypes.DWORD
_pdh.PdhGetFormattedCounterArrayW.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                              ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_pdh.PdhGetFormattedCounterArrayW.restype = wintypes.DWORD
_pdh.PdhCloseQuery.argtypes = [ctypes.c_void_p]
_pdh.PdhCloseQuery.restype = wintypes.DWORD


class Pdh:
    """Bir PDH sorgusu. `counters`: {anahtar: (yol, joker_mi)}"""

    def __init__(self, counters):
        self.q = ctypes.c_void_p()
        if _pdh.PdhOpenQueryW(None, 0, ctypes.byref(self.q)) != 0:
            raise OSError("PdhOpenQuery başarısız")
        self.h = {}
        for key, (path, multi) in counters.items():
            hc = ctypes.c_void_p()
            if _pdh.PdhAddEnglishCounterW(self.q, path, 0, ctypes.byref(hc)) == 0:
                self.h[key] = (hc, multi)
        _pdh.PdhCollectQueryData(self.q)      # oran sayaçları için ilk örnek

    def read(self):
        """Her anahtar için değer (joker sayaçlarda {örnek adı: değer}); okunamayanlar None."""
        _pdh.PdhCollectQueryData(self.q)
        out = {}
        fmt = PDH_FMT_DOUBLE | PDH_FMT_NOCAP100
        for key, (hc, multi) in self.h.items():
            if not multi:
                v = _FmtValue()
                ok = _pdh.PdhGetFormattedCounterValue(hc, fmt, None, ctypes.byref(v)) == 0 and v.CStatus in (0, 1)
                out[key] = v.doubleValue if ok else None
                continue
            size, count = wintypes.DWORD(0), wintypes.DWORD(0)
            r = _pdh.PdhGetFormattedCounterArrayW(hc, fmt, ctypes.byref(size), ctypes.byref(count), None)
            if r != PDH_MORE_DATA or not size.value:
                out[key] = None
                continue
            buf = ctypes.create_string_buffer(size.value)
            if _pdh.PdhGetFormattedCounterArrayW(hc, fmt, ctypes.byref(size), ctypes.byref(count), buf) != 0:
                out[key] = None
                continue
            items = ctypes.cast(buf, ctypes.POINTER(_FmtItem))
            out[key] = {items[i].szName: items[i].FmtValue.doubleValue
                        for i in range(count.value) if items[i].FmtValue.CStatus in (0, 1)}
        return out

    def close(self):
        if self.q:
            _pdh.PdhCloseQuery(self.q)
            self.q = ctypes.c_void_p()


COUNTERS = {
    "perf": (r"\Processor Information(_Total)\% Processor Performance", False),
    "limit": (r"\Processor Information(_Total)\% Performance Limit", False),
    "mhz": (r"\Processor Information(_Total)\Processor Frequency", False),
    "tz_temp": (r"\Thermal Zone Information(*)\High Precision Temperature", True),   # 0,1 Kelvin
    "tz_passive": (r"\Thermal Zone Information(*)\% Passive Limit", True),
}


def _valid_temp(c):
    return c is not None and 5.0 < c < 125.0


# ---------------------------------------------------------------------------
class ThermalWatch(threading.Thread):
    """
    cpu_fn()      -> anlık toplam CPU yükü (%)
    top_fn()      -> en çok CPU kullanan işlemin adı
    battery_fn()  -> (yüzde, prizde_mi) ya da None
    alert_cool    -> Monitor.add_alert_cool(key, cooldown, level, msg, **data)
    run_ps        -> sysdash.run_ps (olay günlüğü için)
    """

    def __init__(self, app_dir, cpu_fn, top_fn, battery_fn, alert_cool, run_ps):
        super().__init__(daemon=True)
        self.path = os.path.join(app_dir, "thermal.jsonl")
        self.state_path = os.path.join(app_dir, "thermal_state.json")
        self.cpu_fn, self.top_fn, self.battery_fn = cpu_fn, top_fn, battery_fn
        self.alert_cool, self.run_ps = alert_cool, run_ps
        self.lock = threading.Lock()
        self.hist = deque(maxlen=UI_HOURS * 3600 // SAMPLE_SECS)
        self.cur = None
        self.status = "başlatılıyor"
        self.temp_seen = False          # en az bir geçerli sıcaklık okundu mu
        self.crit_since = {}
        self.crashes = []
        self.crash_err = ""
        self.state = self._load_state()
        self._load_hist()

    # ---- kalıcı durum
    def _load_state(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                s = json.load(f)
                if isinstance(s, dict):
                    return s
        except (OSError, ValueError):
            pass
        return {"since": time.time(), "alerted": []}

    def _save_state(self):
        try:
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.state, f)
            os.replace(tmp, self.state_path)
        except OSError:
            pass

    def _read_file(self):
        rows = []
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for ln in f:
                    try:
                        rows.append(json.loads(ln))
                    except ValueError:
                        continue          # ani kapanmada yarım kalan son satır
        except OSError:
            pass
        return rows

    def _load_hist(self):
        rows = self._read_file()
        cut = time.time() - KEEP_DAYS * 86400
        keep = [r for r in rows if r.get("t", 0) >= cut]
        if len(keep) != len(rows):
            try:
                tmp = self.path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.writelines(json.dumps(r, separators=(",", ":")) + "\n" for r in keep)
                os.replace(tmp, self.path)
            except OSError:
                pass
        ui_cut = time.time() - UI_HOURS * 3600
        for r in keep:
            if r["t"] >= ui_cut:
                self.hist.append(r)
            if _valid_temp(r.get("tc")):
                self.temp_seen = True

    def _persist(self, row):
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())      # ani kapanmada son ölçüm kaybolmasın
        except OSError:
            pass

    # ---- ölçüm
    def sample(self, pdh):
        v = pdh.read()
        temps = [k / 10.0 - 273.15 for k in (v.get("tz_temp") or {}).values() if k]
        temps = [round(c, 1) for c in temps if _valid_temp(c)]
        passive = [p for p in (v.get("tz_passive") or {}).values() if p is not None]
        bat = None
        try:
            bat = self.battery_fn()
        except Exception:
            pass
        row = {
            "t": round(time.time(), 1),
            "tc": max(temps) if temps else None,
            "pf": round(v["perf"]) if v.get("perf") is not None else None,
            "lim": round(v["limit"]) if v.get("limit") is not None else None,
            "mhz": round(v["mhz"]) if v.get("mhz") else None,
            "pas": round(min(passive)) if passive else None,
            "cpu": round(self.cpu_fn() or 0),
            "top": self.top_fn() or "",
        }
        if bat:
            row["bat"], row["ac"] = round(bat[0]), 1 if bat[1] else 0
        return row

    def check_alerts(self, r):
        now = r["t"]

        def sustained(key, cond, secs):
            if not cond:
                self.crit_since.pop(key, None)
                return False
            self.crit_since.setdefault(key, now)
            return now - self.crit_since[key] >= secs

        tc = r.get("tc")
        top = f' En çok CPU kullanan: {r["top"]}.' if r.get("top") else ""
        if tc is not None:
            if sustained("temp_high", tc >= TEMP_HIGH, 60):
                self.alert_cool(("thermal", "temp_high"), 900, "high",
                                f"İşlemci bölgesi {tc:.0f}°C: 1 dakikadır {TEMP_HIGH:.0f}°C üzerinde. Bilgisayar kendini "
                                f"korumak için kapanabilir.{top}", name=r.get("top") or "")
            elif sustained("temp_warn", tc >= TEMP_WARN, 120):
                self.alert_cool(("thermal", "temp_warn"), 1800, "warn",
                                f"Sıcaklık yüksek: {tc:.0f}°C (2 dakikadır {TEMP_WARN:.0f}°C üzerinde).{top}",
                                name=r.get("top") or "")
        lim = r.get("lim")
        if lim is not None and sustained("limit", lim < LIMIT_WARN, 300):
            self.alert_cool(("thermal", "limit"), 6 * 3600, "warn",
                            f"İşlemci 5 dakikadır donanım yazılımı tarafından %{lim} performansa sınırlanıyor. "
                            f"Genelde ısı ya da güç sınırından olur (tozlu fan, kurumuş termal macun, zayıf adaptör).")
        pas = r.get("pas")
        if pas is not None and sustained("passive", pas < 100, 120):
            self.alert_cool(("thermal", "passive"), 3600, "warn",
                            f"Windows ısı bölgesi pasif soğutma uyguluyor: işlemci %{pas} ile sınırlı (aşırı ısınma).")

    # ---- ani kapanmalar
    def check_crashes(self):
        script = (
            f"$since=(Get-Date).AddDays(-{CRASH_DAYS});"
            "$e=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';Id=41;"
            "StartTime=$since} -ErrorAction SilentlyContinue);"
            "@($e | ForEach-Object { [pscustomobject]@{t=[double]([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds();"
            "bug=[string]$_.Properties[0].Value} }) | ConvertTo-Json -Compress"
        )
        try:
            code, out, err = self.run_ps(script, timeout=60)
            out = out.strip()
            evs = json.loads(out) if out else []
            if isinstance(evs, dict):
                evs = [evs]
            self.crash_err = ""
        except Exception as e:
            self.crash_err = str(e)[:200]
            return
        rows = self._read_file() if evs else []
        crashes = []
        for ev in sorted(evs, key=lambda x: x["t"], reverse=True):
            boot_t = ev["t"]
            before = [r for r in rows if boot_t - 6 * 3600 <= r.get("t", 0) < boot_t]
            last = before[-1] if before else None
            prev = before[-15:] if before else []       # ~5 dk
            crashes.append({
                "boot": boot_t, "bug": ev.get("bug") or "0",
                "last": last,
                "peak_cpu": max((r.get("cpu") or 0) for r in prev) if prev else None,
                "min_lim": min((r["lim"] for r in prev if r.get("lim") is not None), default=None),
                "max_tc": max((r["tc"] for r in prev if r.get("tc") is not None), default=None),
            })
        self.crashes = crashes
        alerted = set(self.state.get("alerted", []))
        new = [c for c in crashes if c["boot"] > self.state.get("since", 0) and str(int(c["boot"])) not in alerted]
        for c in reversed(new):
            self.alert_cool(("thermal", "crash", int(c["boot"])), 10 ** 9, "high", crash_text(c))
            alerted.add(str(int(c["boot"])))
        if new:
            self.state["alerted"] = sorted(alerted)[-50:]
            self._save_state()

    # ---- döngü
    def run(self):
        try:
            pdh = Pdh(COUNTERS)
        except Exception as e:
            self.status = f"sayaçlar açılamadı: {e}"
            return
        self.status = "ok"
        last_crash = 0
        time.sleep(2)
        while True:
            t0 = time.time()
            try:
                r = self.sample(pdh)
                with self.lock:
                    self.cur = r
                    self.hist.append(r)
                if _valid_temp(r.get("tc")):
                    self.temp_seen = True
                self._persist(r)
                self.check_alerts(r)
            except Exception:
                traceback.print_exc()
            if t0 - last_crash >= CRASH_CHECK_SECS:
                last_crash = t0
                threading.Thread(target=self._crash_safe, daemon=True).start()
            time.sleep(max(1.0, SAMPLE_SECS - (time.time() - t0)))

    def _crash_safe(self):
        try:
            self.check_crashes()
        except Exception:
            traceback.print_exc()

    # ---- API
    def summary(self, points=360):
        points = max(10, min(int(points), 5000))
        with self.lock:
            hist = list(self.hist)
            cur = self.cur
        step = max(1, len(hist) // points)
        hs = hist[::step]
        day = [r for r in hist if r.get("lim") is not None]
        limited = sum(1 for r in day if r["lim"] < LIMIT_WARN)
        return {
            "status": self.status, "interval": SAMPLE_SECS,
            "temp_supported": self.temp_seen, "cur": cur,
            "hist": {"t": [r["t"] for r in hs], "tc": [r.get("tc") for r in hs], "pf": [r.get("pf") for r in hs],
                     "lim": [r.get("lim") for r in hs], "cpu": [r.get("cpu") for r in hs]},
            "limited_pct": round(limited * 100 / len(day)) if day else None,
            "hours": round(len(hist) * SAMPLE_SECS / 3600, 1),
            "crashes": self.crashes[:10], "crash_err": self.crash_err,
            "thresholds": {"temp_warn": TEMP_WARN, "temp_high": TEMP_HIGH, "limit_warn": LIMIT_WARN},
        }


def crash_text(c):
    t = time.strftime("%d.%m %H:%M", time.localtime(c["boot"]))
    msg = f"Bilgisayar beklenmedik şekilde kapanmış ({t} açılışından önce)."
    last = c.get("last")
    if last:
        bits = [f'saat {time.strftime("%H:%M", time.localtime(last["t"]))}', f'CPU %{last.get("cpu", 0)}']
        if last.get("lim") is not None:
            bits.append(f'performans sınırı %{last["lim"]}')
        if last.get("tc") is not None:
            bits.append(f'{last["tc"]:.0f}°C')
        if last.get("top"):
            bits.append(f'en yoğun: {last["top"]}')
        msg += " Kapanmadan önceki son ölçüm: " + ", ".join(bits) + "."
    else:
        msg += " Kapanmadan önceye ait ölçüm yok (Gözcü o sırada çalışmıyordu)."
    if str(c.get("bug", "0")) == "0":
        msg += " Hata kodu yok: elektrik kesilmesi ya da donanımın kendini kapatması (aşırı ısınma koruması gibi)."
    return msg
