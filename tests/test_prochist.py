"""Program bazlı kaynak geçmişi."""
import json
import time

import prochist
from prochist import MB, ProcHistory


def procs(**cpu):
    """ad=cpu çiftlerinden işlem listesi; 'tarayici' iki işlemden oluşur."""
    out = []
    for name, c in cpu.items():
        if name == "tarayici":
            out += [{"name": "tarayici.exe", "cpu": c / 2, "mem": 300 * MB}, {"name": "tarayici.exe", "cpu": c / 2, "mem": 200 * MB}]
        else:
            out.append({"name": name + ".exe", "cpu": c, "mem": 100 * MB})
    return out


def fill(h, t0, minutes, fn):
    for m in range(minutes):
        for s in (5, 35):
            h.add(t0 + m * 60 + s, fn(m))


def test_same_name_processes_are_grouped_and_minute_is_averaged(tmp_path):
    h = ProcHistory(str(tmp_path / "p.jsonl"))
    t0 = 1_700_000_040
    h.add(t0 + 1, procs(tarayici=20, derleyici=60))
    h.add(t0 + 30, procs(tarayici=40, derleyici=0))
    row = h.add(t0 + 61, procs(tarayici=1))
    assert row == [t0 + 60, {"tarayici.exe": [30.0, 500], "derleyici.exe": [30.0, 100]}]


def test_only_top_programs_are_kept_per_minute(tmp_path):
    h = ProcHistory(str(tmp_path / "p.jsonl"))
    t0 = 1_700_000_040
    many = [{"name": f"p{i:02d}.exe", "cpu": float(i), "mem": i * MB} for i in range(40)]
    h.add(t0 + 1, many)
    row = h.add(t0 + 61, many)
    assert len(row[1]) <= prochist.TOP_CPU + prochist.TOP_MEM
    assert "p39.exe" in row[1] and "p00.exe" not in row[1]
    idle = ProcHistory(str(tmp_path / "bos.jsonl"))
    idle.add(t0 + 1, [{"name": "bos.exe", "cpu": 0.0, "mem": 50 * MB}])
    assert idle.add(t0 + 61, [])[1] == {"bos.exe": [0.0, 50]}          # CPU'su olmayan da bellek sırasından girer


def test_query_ranks_by_cpu_over_the_window_and_finds_the_peak(tmp_path):
    h = ProcHistory(str(tmp_path / "p.jsonl"))
    t0 = int(time.time() // 60) * 60 - 3 * 3600
    # tarayıcı hep %10; yedekleme yalnızca 100.-109. dakikalarda %90
    fill(h, t0, 180, lambda m: procs(tarayici=10, yedek=90 if 100 <= m < 110 else 0))
    q = h.query(24)
    assert q["minutes"] == 179 and [x["name"] for x in q["top"]][:2] == ["tarayici.exe", "yedek.exe"]
    tar, yed = q["top"][0], q["top"][1]
    assert tar["avg"] == 10.0 and tar["peak"] == 10.0 and tar["mem_mb"] == 500
    assert yed["peak"] == 90.0 and t0 + 100 * 60 < yed["peak_t"] <= t0 + 110 * 60
    assert 4.5 <= yed["avg"] <= 5.5                                   # aralığın tümüne göre ortalama
    assert len(yed["series"]) <= prochist.POINTS and max(yed["series"]) == 90.0     # kısa yoğunluk grafikte kaybolmaz
    assert yed["series"][0] == 0.0
    last_hour = h.query(1)
    assert [x["name"] for x in last_hour["top"]] == ["tarayici.exe"] or last_hour["top"][1]["avg"] == 0


def test_persists_reloads_and_ignores_garbage(tmp_path):
    p = tmp_path / "p.jsonl"
    h = ProcHistory(str(p))
    t0 = int(time.time() // 60) * 60 - 600
    fill(h, t0, 5, lambda m: procs(tarayici=10))
    h.flush()
    assert len(p.read_text(encoding="utf-8").splitlines()) == 5
    with open(p, "a", encoding="utf-8") as f:
        f.write("{yarım\n" + json.dumps([time.time() - 30 * 86400, {"eski.exe": [5, 5]}]) + "\n" + json.dumps([1, 2, 3]) + "\n")
    again = ProcHistory(str(p))
    assert len(again.rows) == 5 and again.query(1)["top"][0]["name"] == "tarayici.exe"
    assert ProcHistory(str(tmp_path / "yok.jsonl")).query(24) == {"hours": 24, "minutes": 0, "from": 0, "to": 0, "top": []}
