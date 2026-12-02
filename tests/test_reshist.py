import json
import time

from reshist import FIELDS, ResHistory, downsample


def feed(h, t0, minutes):
    """Her dakikaya iki örnek verir."""
    for m in range(minutes):
        for s in (5, 35):
            h.add(t0 + m * 60 + s, 10.0, 50.0, 1000, 500, 10, 20)


def test_minute_average_and_peak(tmp_path):
    h = ResHistory(str(tmp_path / "r.jsonl"))
    t0 = 1_700_000_040          # dakika başı
    assert t0 % 60 == 0
    h.add(t0 + 1, 10, 40, 100, 50, 0, 0)
    h.add(t0 + 30, 30, 60, 300, 150, 0, 0)
    assert h.add(t0 + 59, 20, 50, 200, 100, 0, 0) is None       # dakika dolmadı
    row = h.add(t0 + 61, 99, 99, 0, 0, 0, 0)                    # yeni dakika -> önceki kaydedilir
    assert row == [t0 + 60, 20.0, 30, 50.0, 200, 100, 0, 0]
    assert len(row) == len(FIELDS) + 1


def test_persists_and_reloads(tmp_path):
    p = str(tmp_path / "r.jsonl")
    h = ResHistory(p)
    t0 = int(time.time() // 60) * 60 - 600
    feed(h, t0, 5)
    h.flush()
    with open(p, encoding="utf-8") as f:
        lines = [json.loads(x) for x in f]
    assert len(lines) == 5
    assert len(ResHistory(p).rows) == 5


def test_old_and_corrupt_lines_are_dropped(tmp_path):
    p = tmp_path / "r.jsonl"
    now = time.time()
    good = [now - 60, 1, 2, 3, 4, 5, 6, 7]
    old = [now - 30 * 86400, 1, 2, 3, 4, 5, 6, 7]
    p.write_text("\n".join([json.dumps(old), "{yarım", json.dumps([1, 2]), json.dumps(good)]) + "\n", encoding="utf-8")
    assert list(ResHistory(str(p)).rows) == [good]


def test_query_window_and_fields(tmp_path):
    h = ResHistory(str(tmp_path / "r.jsonl"))
    t0 = int(time.time() // 60) * 60 - 3 * 3600
    feed(h, t0, 180)
    q = h.query(1)
    assert 58 <= len(q["t"]) <= 61
    assert set(FIELDS) <= set(q) and all(len(q[f]) == len(q["t"]) for f in FIELDS)
    assert len(h.query(24)["t"]) == 179            # son dakika henüz kapanmadı


def test_downsample_keeps_peak_and_limits_points():
    rows = [[i * 60, 10.0, 10.0, 50.0, 0, 0, 0, 0] for i in range(1000)]
    rows[500][2] = 97.0                              # tek dakikalık CPU zirvesi
    out = downsample(rows, 100)
    assert len(out) <= 100
    assert max(r[2] for r in out) == 97.0            # zirve ortalamada kaybolmaz
    assert all(r[1] == 10.0 for r in out)
    assert downsample(rows[:50], 100) == rows[:50]
