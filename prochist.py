"""
Gözcü - program bazlı kaynak geçmişi ("dün gece CPU'yu kim kullandı?").

Monitor her ~2 sn'de işlem listesini verir. Aynı adlı işlemler (ör. tarayıcının 30 işlemi) tek program sayılır;
her dakikanın sonunda yalnızca o dakikanın en çok CPU ve bellek kullanan programları saklanır. Böylece 7 günlük
geçmiş birkaç MB'ı geçmez. Kayıtlar APP_DIR/prochist.jsonl dosyasına dakikada bir satır olarak eklenir.

Satır biçimi: [t, {"program adı": [cpu_ortalama_yüzde, bellek_en_yüksek_MB], ...}]
CPU yüzdesi tüm çekirdeklerin toplamına göredir (Genel Bakış'taki CPU ile aynı ölçek).
"""
import json
import os
import threading
import time
from collections import deque

KEEP_DAYS = 7
BUCKET_SECS = 60
TOP_CPU, TOP_MEM = 8, 5           # dakika başına saklanan program sayısı
MIN_CPU = 0.3                     # bundan az CPU kullanan program o dakika için saklanmaz
POINTS = 60                       # panele gönderilen seri uzunluğu
MB = 1024 * 1024


class ProcHistory:
    def __init__(self, path, keep_days=KEEP_DAYS, bucket_secs=BUCKET_SECS):
        self.path = path
        self.keep = keep_days * 86400
        self.bucket = bucket_secs
        self.lock = threading.Lock()
        self.rows = deque(maxlen=self.keep // bucket_secs)
        self._b = None                # açık dakikanın başlangıcı
        self._n = 0                   # o dakikadaki örnek sayısı
        self._cpu, self._mem = {}, {}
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
                    if isinstance(r, list) and len(r) == 2 and isinstance(r[1], dict) and r[0] >= lo:
                        self.rows.append(r)
        except OSError:
            return
        if total > len(self.rows) + 1440:      # bir günden fazla eski satır birikmişse dosyayı yeniden yaz
            tmp = self.path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    for r in self.rows:
                        f.write(json.dumps(r, ensure_ascii=False) + "\n")
                os.replace(tmp, self.path)
            except OSError:
                pass

    def _append(self, row):
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        except OSError:
            pass

    # ---- örnekler
    def add(self, now, procs):
        """procs: {"name", "cpu", "mem"} sözlükleri. Dakika dolunca özet satırı kaydedilir ve döndürülür."""
        b = int(now // self.bucket) * self.bucket
        done = None
        with self.lock:
            if self._b is not None and self._b != b:
                done = self._flush_locked()
            if self._b is None:
                self._b, self._n, self._cpu, self._mem = b, 0, {}, {}
            cpu, mem = {}, {}
            for p in procs:
                name = p.get("name") or "?"
                cpu[name] = cpu.get(name, 0.0) + (p.get("cpu") or 0.0)
                mem[name] = mem.get(name, 0) + (p.get("mem") or 0)
            self._n += 1
            for name, v in cpu.items():
                self._cpu[name] = self._cpu.get(name, 0.0) + v
            for name, v in mem.items():
                if v > self._mem.get(name, 0):
                    self._mem[name] = v
        if done is not None:
            self._append(done)
        return done

    def _flush_locked(self):
        b, n, cpu, mem = self._b, self._n, self._cpu, self._mem
        self._b = None
        if not n:
            return None
        avg = {name: v / n for name, v in cpu.items()}
        keep = [k for k in sorted(avg, key=avg.get, reverse=True)[:TOP_CPU] if avg[k] >= MIN_CPU]
        keep += [k for k in sorted(mem, key=mem.get, reverse=True)[:TOP_MEM] if k not in keep]
        if not keep:
            return None
        row = [b + self.bucket, {k: [round(avg.get(k, 0.0), 1), round(mem.get(k, 0) / MB)] for k in keep}]
        self.rows.append(row)
        return row

    def flush(self):
        with self.lock:
            done = self._flush_locked()
        if done is not None:
            self._append(done)

    # ---- sorgu
    def query(self, hours, now=None, top=10, points=POINTS):
        """Aralıkta en çok CPU kullanan programlar: ortalama (aralığın tümüne göre), en yüksek dakika ve zamanı,
        en yüksek bellek, ve grafiği için `points` noktalık CPU serisi."""
        now = now or time.time()
        lo = now - hours * 3600
        with self.lock:
            rows = [r for r in self.rows if r[0] >= lo]
        if not rows:
            return {"hours": hours, "minutes": 0, "from": 0, "to": 0, "top": []}
        t0, t1 = rows[0][0], rows[-1][0]
        n = len(rows)
        acc = {}
        for i, (t, d) in enumerate(rows):
            for name, (cpu, mem) in d.items():
                a = acc.get(name)
                if a is None:
                    a = acc[name] = {"sum": 0.0, "peak": -1.0, "peak_t": 0, "mem": 0, "mins": 0, "pts": []}
                a["sum"] += cpu
                a["mins"] += 1
                a["pts"].append((i, cpu))
                if cpu > a["peak"]:
                    a["peak"], a["peak_t"] = cpu, t
                if mem > a["mem"]:
                    a["mem"] = mem
        names = sorted(acc, key=lambda k: acc[k]["sum"], reverse=True)[:top]
        step = max(1, -(-n // points))
        out = []
        for name in names:
            a = acc[name]
            series = [0.0] * (-(-n // step))
            for i, cpu in a["pts"]:           # kovadaki en yüksek dakika: kısa süren yoğunluk grafikte kaybolmasın
                j = i // step
                if cpu > series[j]:
                    series[j] = cpu
            out.append({"name": name, "avg": round(a["sum"] / n, 1), "peak": a["peak"], "peak_t": a["peak_t"],
                        "mem_mb": a["mem"], "minutes": a["mins"], "series": series})
        return {"hours": hours, "minutes": n, "from": t0, "to": t1, "top": [x for x in out if x["avg"] > 0 or x["peak"] > 0]}
