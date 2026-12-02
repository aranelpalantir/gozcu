"""Tepsi simgesi: gizli pencere, ileti işleme ve temiz kapanış (gerçek Windows API ile, tıklamalar taklit edilir)."""
import threading
import time

import pytest

import tray


@pytest.fixture
def t():
    hits = {"open": threading.Event(), "quit": threading.Event(), "tip": "Gözcü — deneme"}
    tr = tray.Tray("", lambda: hits["tip"], hits["open"].set, hits["quit"].set)
    tr.hits = hits
    tr.start()
    assert tr.ready.wait(5)
    if not tr.hwnd:
        pytest.skip(f"pencere oluşturulamadı: {tr.status}")
    yield tr
    tr.stop()
    assert not tr.is_alive()


def click(tr, what):
    assert tr.u.PostMessageW(tr.hwnd, tray.WM_TRAY, 0, what)


def test_left_click_and_double_click_open_panel(t):
    click(t, tray.WM_LBUTTONUP)
    assert t.hits["open"].wait(3)
    t.hits["open"].clear()
    click(t, tray.WM_LBUTTONDBLCLK)
    assert t.hits["open"].wait(3)
    assert not t.hits["quit"].is_set()


def test_menu_commands(t):
    t.u.PostMessageW(t.hwnd, tray.WM_COMMAND, tray.CMD_QUIT, 0)
    assert t.hits["quit"].wait(3)
    t.u.PostMessageW(t.hwnd, tray.WM_COMMAND, 99, 0)           # bilinmeyen komut yok sayılır
    time.sleep(0.2)
    assert t.is_alive() and not t.hits["open"].is_set()


def test_tip_is_refreshed_and_truncated(t):
    assert t._tip == "Gözcü — deneme"
    t.hits["tip"] = "x" * 500
    t.u.PostMessageW(t.hwnd, tray.WM_TIMER, 1, 0)
    for _ in range(30):
        if t._tip != "Gözcü — deneme":
            break
        time.sleep(0.1)
    assert t._tip == "x" * 127


def test_callback_errors_do_not_kill_the_loop():
    def boom():
        raise RuntimeError("panel açılamadı")

    tr = tray.Tray("", lambda: 1 / 0, boom, boom)
    tr.start()
    assert tr.ready.wait(5)
    if not tr.hwnd:
        pytest.skip(tr.status)
    assert tr._tip == "Gözcü"                                    # tip_fn hata verirse varsayılan metin
    tr.u.PostMessageW(tr.hwnd, tray.WM_TRAY, 0, tray.WM_LBUTTONUP)
    time.sleep(0.3)
    assert tr.is_alive()
    tr.stop()
    assert not tr.is_alive() and not tr.ok


def test_stop_removes_icon(t):
    added = t.ok                                                 # masaüstü oturumu yoksa (CI) eklenemeyebilir
    t.stop()
    assert not t.is_alive() and not t.ok
    assert added in (True, False)
