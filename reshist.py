"""
Gözcü - uzun süreli kaynak geçmişi (CPU, bellek, ağ, disk).

Monitor her ~2 sn'de bir örnek verir; burada dakikalık ortalamaya indirilir, bellekte KEEP_DAYS gün tutulur
ve APP_DIR/reshist.jsonl dosyasına dakikada bir satır olarak eklenir. Böylece Genel Bakış grafikleri
1 saat / 24 saat / 7 gün gösterebilir ve Gözcü yeniden başlasa da geçmiş kaybolmaz.

Satır biçimi: [t, cpu_ort, cpu_en_yuksek, bellek_ort, inen_B/s, giden_B/s, disk_okuma_B/s, disk_yazma_B/s]
"""
import json
import os
import threading
import time
from collections import deque

KEEP_DAYS = 7
BUCKET_SECS = 60
MAX_POINTS = 360                  # panele gönderilen en çok nokta (daha fazlası birleştirilir)
FIELDS = ("cpu", "cpu_max", "mem", "down", "up", "dread", "dwrite")


def downsample(rows, max_points=MAX_POINTS):
    """Dakikalık satırları en çok `max_points` noktaya indirir: ortalama alır, cpu_max için en yükseği korur."""
    n = len(rows)
    if n <= max_points:
        return [list(r) for r in rows]
    step = -(-n // max_points)        # yukarı yuvarlanmış bölme
    out = []
    for i in range(0, n, step):
        chunk = rows[i:i + step]
        k = len(chunk)
        row = [chunk[-1][0]]
        for j in range(1, len(FIELDS) + 1):
            vals = [c[j] for c in chunk]
            row.append(max(vals) if FIELDS[j - 1] == "cpu_max" else round(sum(vals) / k, 1))
        out.append(row)
    return out


class ResHistory:
    def __init__(self, path, keep_days=KEEP_DAYS, bucket_secs=BUCKET_SECS):
        self.path = path
        self.keep = keep_days * 86400
        self.bucket = bucket_secs
        self.lock = threading.Lock()
        self.rows = deque(maxlen=self.keep // bucket_secs)
        self._acc = None              # [kova başlangıcı, örnek sayısı, toplamlar..., cpu en yüksek]
        self._load()

    # ---- dosya
    def _load(self):
        lo = time.time() - self.keep
        total = 0
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    total += 1
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(r, list) and len(r) == len(FIELDS) + 1 and r[0] >= lo:
                        self.rows.append(r)
        except OSError:
            return
        if total > len(self.rows) + 1440:      # bir günden fazla eski/bozuk satır birikmişse dosyayı yeniden yaz
            self._rewrite()

    def _rewrite(self):
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                for r in self.rows:
                    f.write(json.dumps(r) + "\n")
            os.replace(tmp, self.path)
        except OSError:
            pass

    def _append(self, row):
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row) + "\n")
        except OSError:
            pass

    # ---- örnekler
    def add(self, now, cpu, mem, down, up, dread, dwrite):
        """Tek örnek ekler; dakika dolunca ortalamayı kaydeder. Kaydedilen satırı (ya da None) döndürür."""
        b = int(now // self.bucket) * self.bucket
        done = None
        with self.lock:
            a = self._acc
            if a is not None and a[0] != b:
                done = self._flush_locked()
                a = None
            if a is None:
                a = self._acc = [b, 0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
            a[1] += 1
            for i, v in enumerate((cpu, mem, down, up, dread, dwrite)):
                a[2 + i] += v
            a[8] = max(a[8], cpu)
        if done is not None:
            self._append(done)
        return done

    def _flush_locked(self):
        a, self._acc = self._acc, None
        if not a or not a[1]:
            return None
        n = a[1]
        row = [a[0] + self.bucket, round(a[2] / n, 1), round(a[8], 1), round(a[3] / n, 1),
               round(a[4] / n), round(a[5] / n), round(a[6] / n), round(a[7] / n)]
        self.rows.append(row)
        return row

    def flush(self):
        """Yarım kalan dakikayı da yazar (kapanırken)."""
        with self.lock:
            done = self._flush_locked()
        if done is not None:
            self._append(done)

    # ---- sorgu
    def query(self, hours, now=None, max_points=MAX_POINTS):
        now = now or time.time()
        lo = now - hours * 3600
        with self.lock:
            rows = [r for r in self.rows if r[0] >= lo]
        pts = downsample(rows, max_points)
        out = {"t": [r[0] for r in pts], "hours": hours, "span": (rows[-1][0] - rows[0][0]) if rows else 0}
        for j, name in enumerate(FIELDS, start=1):
            out[name] = [r[j] for r in pts]
        return out
