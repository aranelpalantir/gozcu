"""Tuzak (yem) dosyalar: koyma, tetiklenme, güvenli kaldırma."""
import json
import os

import pytest

import ransom


@pytest.fixture
def env(tmp_path):
    folder = tmp_path / "Belgeler"
    folder.mkdir()
    attrs = []
    d = ransom.Decoys(str(tmp_path / "decoys.json"), set_attrs=lambda p, a: attrs.append((os.path.basename(p), a)))
    return d, str(folder), attrs, tmp_path


def paths(folder):
    return [os.path.join(folder, n) for n in ransom.DECOY_NAMES]


def test_names_sort_first_and_last_and_are_recognised():
    names = ["rapor.docx", "Ayse.docx", "zeynep.xlsx", *ransom.DECOY_NAMES]
    ordered = sorted(names, key=str.lower)
    assert ordered[0] == ransom.DECOY_NAMES[0] and ordered[-1] == ransom.DECOY_NAMES[1]
    assert all(ransom.is_decoy_name(os.path.join("x", n)) for n in ransom.DECOY_NAMES)
    assert not ransom.is_decoy_name("rapor.docx")


def test_lay_creates_hidden_system_files_once(env):
    d, folder, attrs, _ = env
    assert d.lay([folder]) == (2, 0)
    for p in paths(folder):
        data = open(p, "rb").read()
        assert data.startswith(ransom.DECOY_MARK.encode()) and len(data) < 1000          # zararsız düz metin
    assert {a for _, a in attrs} == {ransom.FILE_ATTRIBUTE_HIDDEN | ransom.FILE_ATTRIBUTE_SYSTEM}
    assert d.lay([folder]) == (0, 0)                      # ikinci kez bir şey yapmaz
    assert d.status() == {"count": 2, "tripped": 0}
    # kayıt diske yazıldı ve yeni örnek tarafından okunur
    assert ransom.Decoys(d.store).status()["count"] == 2


def test_each_decoy_has_unique_content(env):
    d, folder, _, _ = env
    d.lay([folder])
    a, b = (open(p, "rb").read() for p in paths(folder))
    assert a != b


def test_reading_or_touching_does_not_trigger(env):
    d, folder, _, _ = env
    d.lay([folder])
    for p in paths(folder):
        open(p, "rb").read()                               # yedekleme programı okur / kopyalar
    assert d.check() == []
    p = paths(folder)[0]
    st = os.stat(p)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))      # yalnızca zaman damgası: içerik aynı
    assert d.check() == [] and d.check() == []


def test_modification_triggers_once(env):
    d, folder, _, _ = env
    d.lay([folder])
    p = paths(folder)[1]
    with open(p, "ab") as f:
        f.write(b"x")
    t = d.check()
    assert len(t) == 1 and t[0]["path"] == p and "değiştirildi" in t[0]["reason"]
    assert d.check() == []                                 # aynı yem için tekrar uyarı yok
    assert d.status()["tripped"] == 1


def test_same_size_encryption_is_caught_by_hash(env):
    d, folder, _, _ = env
    d.lay([folder])
    p = paths(folder)[0]
    data = bytearray(open(p, "rb").read())
    data[-5] ^= 0x55                                       # boyut aynı, içerik farklı
    open(p, "wb").write(bytes(data))
    st = os.stat(p)
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000))
    assert len(d.check()) == 1


def test_rename_and_delete_trigger(env):
    d, folder, _, _ = env
    d.lay([folder])
    a, b = paths(folder)
    os.rename(a, a + ".locked")
    os.remove(b)
    t = {x["path"]: x["reason"] for x in d.check()}
    assert set(t) == {a, b} and all("silindi ya da yeniden adlandırıldı" in r for r in t.values())


def test_lay_rearms_after_trip(env):
    d, folder, _, _ = env
    d.lay([folder])
    os.remove(paths(folder)[0])
    assert len(d.check()) == 1
    assert d.lay([folder]) == (1, 0)
    assert d.check() == [] and d.status() == {"count": 2, "tripped": 0}


def test_does_not_overwrite_someone_elses_file(env):
    d, folder, _, _ = env
    mine = paths(folder)[0]
    open(mine, "w").write("kullanicinin kendi dosyasi")
    assert d.lay([folder]) == (1, 0)
    assert open(mine).read() == "kullanicinin kendi dosyasi"


def test_remove_deletes_only_own_unchanged_decoys(env):
    d, folder, _, _ = env
    d.lay([folder])
    a, b = paths(folder)
    with open(b, "ab") as f:
        f.write(b"degisti")                                # içeriği artık bizim yazdığımız değil
    removed, kept = d.remove_all([folder])
    assert removed == 1 and kept == [b]
    assert not os.path.exists(a) and os.path.exists(b)
    assert d.status()["count"] == 0


def test_tampered_registry_cannot_delete_other_files(env):
    d, folder, _, tmp = env
    victim = tmp / "Belgeler" / "onemli.docx"
    victim.write_bytes(b"onemli")
    sysfile = tmp / "baska" / "!!_gozcu-yem-bas.docx"          # doğru ad ama izlenen klasör değil
    sysfile.parent.mkdir()
    sysfile.write_bytes(ransom.decoy_content("t"))
    import hashlib
    json.dump({"files": [
        {"path": str(victim), "sha": hashlib.sha256(b"onemli").hexdigest(), "size": 6, "mtime": 0},
        {"path": str(sysfile), "sha": hashlib.sha256(ransom.decoy_content("t")).hexdigest(), "size": 1, "mtime": 0}]},
        open(d.store, "w"))
    d.load()
    removed, kept = d.remove_all([folder])
    assert removed == 0 and victim.exists() and sysfile.exists()         # ad kalıbı / klasör / içerik işareti doğrulaması


def test_unwritable_folder_is_counted_not_fatal(env):
    d, folder, _, tmp = env
    assert d.lay([str(tmp / "yok")]) == (0, 2)


def test_corrupt_store_is_ignored(tmp_path):
    p = tmp_path / "decoys.json"
    p.write_text("{bozuk")
    assert ransom.Decoys(str(p)).status()["count"] == 0


def test_real_hidden_system_attributes_on_windows(tmp_path):
    import ctypes
    d = ransom.Decoys(str(tmp_path / "decoys.json"))
    folder = tmp_path / "K"
    folder.mkdir()
    d.lay([str(folder)])
    a = ctypes.windll.kernel32.GetFileAttributesW(paths(str(folder))[0])
    assert a & 0x2 and a & 0x4
    removed, _ = d.remove_all([str(folder)])
    assert removed == 2 and not os.path.exists(paths(str(folder))[0])


def test_decoy_alert_does_not_change_suspend_rule_in_detector():
    """Yem tetiklenmesi Detector'a bir yol ekler; Detector'un kararlarını (verdict) kendi başına değiştirmez."""
    det = ransom.Detector()
    det.note_recent(r"C:\Belgeler\!!_gozcu-yem-bas.docx")
    assert det.verdict() is None
