"""
Gözcü - kullanıcı ayarları (uyarı eşikleri, güncelleme denetimi).

APP_DIR/settings.json içinde durur. Bilinmeyen anahtarlar yok sayılır, sayılar izin verilen aralığa
sıkıştırılır; dosya yoksa ya da bozuksa varsayılanlar kullanılır.
"""
import json
import os
import threading

# anahtar -> (varsayılan, en az, en çok)   |   mantıksal ayarlar için (varsayılan, None, None)
SPEC = {
    "cpu_pct": (90, 50, 100),        # CPU bu yüzdenin üzerinde kalırsa uyar
    "cpu_secs": (30, 10, 600),       # ...bu kadar saniye boyunca (bellek için de geçerli)
    "mem_pct": (92, 50, 100),
    "disk_pct": (95, 50, 100),
    "temp_warn": (88, 50, 110),      # °C, 2 dk üzerinde -> uyarı
    "temp_high": (95, 55, 115),      # °C, 1 dk üzerinde -> yüksek öncelik
    "summary_hour": (-1, -1, 23),    # günlük Telegram özetinin saati (0-23); -1 = özet gönderilmez
    "ransom_suspend": (False, None, None),  # fidye yazılımı şüphesinde sorumlu işlemi otomatik askıya al (varsayılan kapalı)
    "ransom_decoys": (False, None, None),  # kişisel klasörlere gizli tuzak (yem) dosyalar koy; değişirlerse uyar (varsayılan kapalı)
    "update_check": (False, None, None),   # günde bir GitHub'da yeni sürüm var mı diye bak (varsayılan kapalı)
}


def clean(values, base=None):
    """Ham sözlükten geçerli ayarları üretir. `base` verilirse eksik anahtarlar ondan alınır."""
    out = dict(base) if base else {k: v[0] for k, v in SPEC.items()}
    for k, (default, lo, hi) in SPEC.items():
        if k not in (values or {}):
            continue
        v = values[k]
        if lo is None:
            out[k] = bool(v)
            continue
        try:
            n = float(v)
        except (TypeError, ValueError):
            continue
        if n != n:          # NaN
            continue
        n = max(lo, min(hi, n))
        out[k] = int(n) if isinstance(default, int) else n
    if out["temp_high"] <= out["temp_warn"]:      # yüksek eşik uyarı eşiğinin üzerinde olmalı
        out["temp_high"] = min(SPEC["temp_high"][2], out["temp_warn"] + 1)
    return out


class Settings:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.v = clean({})
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                self.v = clean(d)
        except (OSError, ValueError):
            pass

    def get(self, key):
        return self.v[key]

    def update(self, values):
        """Verilen anahtarları günceller ve kaydeder. -> (ok, hata)"""
        with self.lock:
            new = clean(values, self.v)
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(new, f)
                os.replace(tmp, self.path)
            except OSError as e:
                return False, f"Ayarlar kaydedilemedi: {e}"
            self.v = new
            return True, ""

    def describe(self):
        return {"values": dict(self.v),
                "spec": {k: {"default": d, "min": lo, "max": hi} for k, (d, lo, hi) in SPEC.items()}}
