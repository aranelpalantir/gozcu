"""Olay dosyası: uyarıların programa göre gruplanması."""
import incidents

A = r"C:\Program Files\Ornek\ornek.exe"
B = r"C:\Users\kullanici\AppData\Local\Temp\ornek.exe"


def row(t, name, level="warn", exe="", cat="net", pid=None, msg="m", parent=""):
    return {"t": t, "name": name, "level": level, "exe": exe, "cat": cat, "pid": pid, "msg": msg, "parent": parent}


def test_groups_by_name_and_exe_with_counts_and_order():
    rows = [row(10, "ornek.exe", "high", A, "ransom", 5), row(20, "ornek.exe", "warn", A, "net", 5),
            row(15, "ornek.exe", "warn", B, "net", 9), row(5, "baska.exe", "warn", "", "net")]
    gs = incidents.group_rows(rows)
    assert len(gs) == 3
    by = {g["key"]: g for g in gs}
    ga, gb = by[incidents.group_key("ornek.exe", A)], by[incidents.group_key("ornek.exe", B)]
    assert (ga["count"], ga["high"], ga["warn"], ga["first"], ga["last"], ga["level"]) == (2, 1, 1, 10, 20, "high")
    assert gb["count"] == 1 and gb["exe"] == B and gb["level"] == "warn"
    assert [r["t"] for r in ga["rows"]] == [10, 20]                       # zaman sırasında
    assert gs[0]["last"] >= gs[1]["last"] >= gs[2]["last"]                 # son görülmeye göre
    assert {c["cat"] for c in ga["cats"]} == {"ransom", "net"} and ga["pids"] == [5]


def test_old_rows_without_exe_join_the_only_matching_path():
    rows = [row(1, "ornek.exe", exe=""), row(2, "ornek.exe", exe=A), row(3, "baska.exe")]
    gs = incidents.group_rows(rows)
    d = {g["name"]: g for g in gs}
    assert d["ornek.exe"]["count"] == 2 and d["ornek.exe"]["exe"] == A
    assert len(gs) == 2


def test_old_rows_stay_separate_when_name_is_ambiguous():
    rows = [row(1, "ornek.exe", exe=""), row(2, "ornek.exe", exe=A), row(3, "ornek.exe", exe=B)]
    gs = incidents.group_rows(rows)
    assert sorted(g["count"] for g in gs) == [1, 1, 1]                      # yanlış programa yapıştırılmaz


def test_exe_path_case_and_slashes_normalised():
    rows = [row(1, "ornek.exe", exe=A), row(2, "Ornek.exe", exe=A.upper()), row(3, "ornek.exe", exe=A.replace("\\", "/"))]
    assert len(incidents.group_rows(rows)) == 1


def test_unnamed_alerts_form_their_own_group_and_junk_rows_are_ignored():
    gs = incidents.group_rows([row(1, ""), row(2, None), "bozuk", None, 5])
    assert len(gs) == 1 and gs[0]["named"] is False and gs[0]["count"] == 2


def test_row_cap_keeps_latest_and_reports_total():
    gs = incidents.group_rows([row(i, "x.exe", exe=A) for i in range(300)], max_rows=50)
    g = gs[0]
    assert g["total_rows"] == 300 and len(g["rows"]) == 50 and g["rows"][-1]["t"] == 299 and g["count"] == 300


def test_extract_ips_dedupes_and_rejects_invalid():
    ips = incidents.extract_ips(["8.8.8.8:443 ve 8.8.8.8", "300.1.1.1 ve 192.168.1.5", None, "v1.2.3.4.5"])
    assert ips == ["8.8.8.8", "192.168.1.5"]
    assert len(incidents.extract_ips(["1.1.1.%d" % i for i in range(100)], limit=10)) == 10


def test_touches_by_path_or_whole_word_name():
    assert incidents.touches("ornek.exe", A, r'"C:\Program Files\Ornek\ornek.exe" /gizli')
    assert not incidents.touches("ornek.exe", A, r"C:\Baska\ornek.exe")
    assert incidents.touches("ornek.exe", "", r"C:\Baska\ornek.exe /x")
    assert not incidents.touches("ornek.exe", "", r"C:\Baska\sornek.exe2")
    assert not incidents.touches("a.e", "", "a.e")                           # çok kısa ad eşleşmez
