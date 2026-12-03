"""Güvenli klasöre kurulum: yalnızca geçici klasörler ve sahte komut çalıştırıcıyla (gerçek izin/kurulum yapılmaz)."""
import os

import installer


def make_src(tmp_path, data=b"MZ" + b"x" * 100):
    p = tmp_path / "Downloads" / "Gozcu.exe"
    p.parent.mkdir()
    p.write_bytes(data)
    return str(p)


class Runner:
    def __init__(self, codes=None):
        self.calls, self.codes = [], list(codes or [])

    def __call__(self, argv):
        self.calls.append(argv)
        return self.codes.pop(0) if self.codes else 0


def test_target_dir():
    assert installer.target_dir({"ProgramFiles": r"C:\Program Files"}) == r"C:\Program Files\Gozcu"
    assert installer.target_dir({"ProgramW6432": r"D:\PF", "ProgramFiles": r"C:\PF86"}) == r"D:\PF\Gozcu"
    assert installer.target_dir({}) == r"C:\Program Files\Gozcu"


def test_acl_steps_users_read_only_admins_full():
    flat = [a for step in installer.acl_steps() for a in step]
    assert "*S-1-5-32-544:(OI)(CI)F" in flat and "*S-1-5-18:(OI)(CI)F" in flat
    assert "*S-1-5-32-545:(OI)(CI)RX" in flat             # Users: yalnızca okuma + çalıştırma
    assert not any(a.startswith("*S-1-5-32-545") and a.endswith("F") for a in flat)
    assert "/inheritance:r" in flat and "/setowner" in flat


def test_install_copies_verifies_and_keeps_old(tmp_path):
    src = make_src(tmp_path)
    dst_dir = str(tmp_path / "ProgramFiles" / "Gozcu")
    run = Runner()
    res = installer.install(src, dst_dir, run, weak=lambda p: False, icacls="icacls.exe")
    assert res["ok"], res
    dst = os.path.join(dst_dir, "Gozcu.exe")
    assert res["dst"] == dst and open(dst, "rb").read() == open(src, "rb").read()
    assert os.path.exists(src)                            # eski dosya SİLİNMEZ
    assert not os.path.exists(dst + ".new")
    assert [c[0] for c in run.calls] == ["icacls.exe", "icacls.exe"] and run.calls[0][1] == dst_dir
    assert src in installer.done_text(res) and "silinmedi" in installer.done_text(res)


def test_acl_before_copy(tmp_path):
    """exe hiçbir an zayıf izinli klasörde durmamalı: kopya, izinler uygulandıktan SONRA yapılır."""
    src = make_src(tmp_path)
    dst_dir = str(tmp_path / "pf" / "Gozcu")
    seen = []

    def run(argv):
        seen.append(os.path.exists(os.path.join(dst_dir, "Gozcu.exe")) or os.path.exists(os.path.join(dst_dir, "Gozcu.exe.new")))
        return 0
    assert installer.install(src, dst_dir, run)["ok"]
    assert seen == [False, False]


def test_acl_failure_aborts_without_copy(tmp_path):
    src = make_src(tmp_path)
    dst_dir = str(tmp_path / "pf" / "Gozcu")
    res = installer.install(src, dst_dir, Runner([0, 5]))
    assert not res["ok"] and "izin" in res["error"].lower()
    assert not os.path.exists(os.path.join(dst_dir, "Gozcu.exe"))
    assert os.path.exists(src)


def test_runner_oserror_aborts(tmp_path):
    src = make_src(tmp_path)

    def run(argv):
        raise OSError("icacls yok")
    res = installer.install(src, str(tmp_path / "pf" / "Gozcu"), run)
    assert not res["ok"] and "icacls yok" in res["error"]


def test_weak_after_install_is_error(tmp_path):
    src = make_src(tmp_path)
    res = installer.install(src, str(tmp_path / "pf" / "Gozcu"), Runner(), weak=lambda p: True)
    assert not res["ok"] and "yazılabiliyor" in res["error"]


def test_weak_unknown_is_not_error(tmp_path):
    src = make_src(tmp_path)
    assert installer.install(src, str(tmp_path / "pf" / "Gozcu"), Runner(), weak=lambda p: None)["ok"]


def test_same_location_refused(tmp_path):
    d = tmp_path / "pf" / "Gozcu"
    d.mkdir(parents=True)
    exe = d / "Gozcu.exe"
    exe.write_bytes(b"MZ123")
    run = Runner()
    res = installer.install(str(exe), str(d), run)
    assert not res["ok"] and "zaten" in res["error"] and run.calls == []


def test_missing_or_non_exe_source(tmp_path):
    assert not installer.install(str(tmp_path / "yok.exe"), str(tmp_path / "x"), Runner())["ok"]
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert not installer.install(str(f), str(tmp_path / "x"), Runner())["ok"]


def test_existing_install_is_swapped_not_lost(tmp_path):
    src = make_src(tmp_path, b"MZ" + b"NEW" * 10)
    dst_dir = tmp_path / "pf" / "Gozcu"
    dst_dir.mkdir(parents=True)
    (dst_dir / "Gozcu.exe").write_bytes(b"MZ" + b"OLD")
    res = installer.install(src, str(dst_dir), Runner())
    assert res["ok"]
    assert (dst_dir / "Gozcu.exe").read_bytes() == open(src, "rb").read()
    assert (dst_dir / "Gozcu.exe.old").read_bytes() == b"MZ" + b"OLD"    # updater.cleanup_leftovers sonra siler


def test_pick_instances_only_our_exes():
    src, dst = r"C:\Users\a\Downloads\Gozcu.exe", r"C:\Program Files\Gozcu\Gozcu.exe"
    procs = [(1, src), (2, dst.lower()), (3, r"C:\Windows\notepad.exe"), (4, None), (5, r"C:\Users\a\Other\Gozcu.exe"),
             (6, src)]
    assert installer.pick_instances(procs, src, dst, self_pid=6) == [1, 2]


def test_done_text_failure():
    assert "Kurulum yapılamadı" in installer.done_text({"ok": False, "error": "x"})


# ---- sysdash.py bağlantıları (gerçek kurulum yapılmaz: geliştirme kopyası FROZEN değildir)
def test_panel_refuses_when_not_frozen(monkeypatch):
    import sysdash
    monkeypatch.setattr(sysdash, "ADMIN", True)
    monkeypatch.setattr(sysdash, "FROZEN", False)
    r = sysdash.post_install_secure({})
    assert r["ok"] is False and "paketlenmiş" in r["error"]


def test_panel_requires_admin(monkeypatch):
    import pytest
    import sysdash
    monkeypatch.setattr(sysdash, "ADMIN", False)
    with pytest.raises(PermissionError):
        sysdash.post_install_secure({})


def test_cli_install_refuses_when_not_frozen(monkeypatch):
    import sysdash
    monkeypatch.setattr(sysdash, "FROZEN", False)
    assert sysdash.cli_install() == 1


def test_install_route_registered():
    import sysdash
    assert sysdash.POST_ROUTES["/api/install"] is sysdash.post_install_secure
