"""PIN kilidi: özet, oturum, boşta kalma, deneme sınırı ve sunucudaki denetim (F12 ile atlatılamaz)."""
import http.client
import json
import threading

import pytest

import auth
import sysdash


class Clock:
    def __init__(self):
        self.t = 1_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture(autouse=True)
def fast_hash(monkeypatch):
    monkeypatch.setattr(auth, "ITERATIONS", 1000)        # testler hızlı koşsun


@pytest.fixture
def a(tmp_path):
    clock = Clock()
    pa = auth.PinAuth(str(tmp_path / "gizli" / "pin.json"), clock=clock)
    pa.t = clock
    return pa


def test_disabled_by_default_lets_everyone_in(a):
    assert not a.enabled and a.check("") and a.check("uydurma")
    assert a.login("1234") == (None, "PIN kapalı")


@pytest.mark.parametrize("pin", ["", "123", "1111", "x" * 65])
def test_weak_pins_are_rejected(a, pin):
    ok, err, sid = a.set_pin(pin)
    assert not ok and err and sid is None and not a.enabled


def test_set_login_and_storage(a):
    ok, err, sid = a.set_pin("4821")
    assert ok and a.enabled and a.check(sid)                  # PIN'i koyan tarayıcı açık kalır
    with open(a.path, encoding="utf-8") as f:
        raw = f.read()
    assert "4821" not in raw and set(json.loads(raw)) == {"salt", "hash", "iter", "idle_min"}
    assert not a.check("") and not a.check("uydurma") and not a.check(None)
    sid2, err = a.login("4821")
    assert sid2 and sid2 != sid and a.check(sid2)
    again = auth.PinAuth(a.path, clock=a.t)                    # yeniden başlatma: PIN kalır, oturumlar düşer
    assert again.enabled and not again.check(sid) and again.login("4821")[0]


def test_idle_timeout_needs_real_activity(a):
    _, _, sid = a.set_pin("4821", idle_min=10)
    a.t.t += 9 * 60
    assert a.check(sid)                                        # check süreyi uzatmaz
    a.t.t += 2 * 60
    assert not a.check(sid) and not a.touch(sid)               # 11 dk etkinlik yok: düştü
    sid, _ = a.login("4821")
    for _ in range(5):
        a.t.t += 9 * 60
        assert a.touch(sid)                                    # etkinlik oldukça açık kalır
    a.logout(sid)
    assert not a.check(sid)


def test_lockout_grows_and_blocks_even_the_right_pin(a):
    a.set_pin("4821")
    for _ in range(auth.FREE_TRIES - 1):
        sid, err = a.login("0000")
        assert sid is None and "deneme hakkı" in err and a.wait_secs() == 0
    assert a.login("0000")[0] is None and a.wait_secs() == auth.LOCK_BASE
    sid, err = a.login("4821")
    assert sid is None and "saniye" in err                     # bekleme sürerken doğru PIN de kabul edilmez
    a.t.t += auth.LOCK_BASE + 1
    assert a.login("0000")[0] is None and a.wait_secs() == auth.LOCK_BASE * 2      # süre katlanır
    a.t.t += 10 ** 6
    for _ in range(40):
        a.login("0000")
        a.t.t += auth.LOCK_MAX + 1
    a.login("0000")
    assert a.wait_secs() == auth.LOCK_MAX                      # üst sınır
    a.t.t += auth.LOCK_MAX + 1
    assert a.login("4821")[0] and a.fails == 0


def test_change_and_remove_need_current_pin(a):
    _, _, sid = a.set_pin("4821")
    other, _ = a.login("4821")
    assert a.set_pin("9753", current="yanlış")[0] is False and a.check(sid)
    ok, _, new_sid = a.set_pin("9753", current="4821")
    assert ok and a.check(new_sid) and not a.check(sid) and not a.check(other)     # eski oturumlar düşer
    assert a.login("4821")[0] is None and a.login("9753")[0]
    ok, _, same = a.set_pin("", current="9753", idle_min=45, sid=new_sid)          # yalnızca süre
    assert ok and same == new_sid and a.check(new_sid) and a.idle_secs() == 45 * 60
    assert a.set_pin("", current="yanlış", remove=True)[0] is False and a.enabled
    assert a.set_pin("", current="9753", remove=True)[0] is True
    assert not a.enabled and a.check("") and not __import__("os").path.exists(a.path)


def test_unreadable_pin_file_keeps_panel_locked(tmp_path):
    p = tmp_path / "pin.json"
    p.write_text("{bozuk", encoding="utf-8")
    pa = auth.PinAuth(str(p))
    assert pa.enabled and pa.load_error and not pa.check("") and pa.login("1234")[0] is None
    pa.reset()
    assert not pa.enabled and not p.exists()


# ---- sunucu: geçerli oturum olmadan hiçbir uç nokta veri vermez / eylem çalıştırmaz
@pytest.fixture
def srv(tmp_path, monkeypatch):
    pa = auth.PinAuth(str(tmp_path / "pin.json"))
    monkeypatch.setattr(sysdash, "AUTH", pa)
    monkeypatch.setattr(sysdash, "persist_alert", lambda ev: None)
    monkeypatch.setattr(sysdash, "NOTIFY", None)
    ran = []
    monkeypatch.setitem(sysdash.POST_ROUTES, "/api/quit", lambda b: ran.append("quit") or {"ok": True})
    monkeypatch.setitem(sysdash.GET_ROUTES, "/api/overview", lambda q: {"gizli": "veri"})
    server = sysdash.Server(("127.0.0.1", 0), sysdash.Handler)
    port = server.server_address[1]
    monkeypatch.setattr(sysdash, "PORT", port)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method, path, body=None, headers=None, cookie=None):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
        if cookie:
            h["Cookie"] = cookie
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        out = (r.status, data, r.getheader("Set-Cookie") or "")
        c.close()
        return out

    call.pa, call.ran, call.token = pa, ran, {"X-Token": sysdash.TOKEN}
    yield call
    server.shutdown()
    server.server_close()


def test_without_pin_everything_works_as_before(srv):
    assert srv("GET", "/api/overview")[0] == 200
    assert srv("POST", "/api/quit", {}, srv.token)[0] == 200 and srv.ran == ["quit"]
    assert b"__SYSDASH_TOKEN__" not in srv("GET", "/")[1] and sysdash.TOKEN.encode() in srv("GET", "/")[1]


def test_locked_panel_gives_nothing_without_session(srv):
    srv.pa.set_pin("4821")
    page = srv("GET", "/")[1]
    assert b"kilitli" in page and sysdash.TOKEN.encode() not in page and b"renderOverview" not in page
    for path in sorted(set(sysdash.GET_ROUTES) - {"/api/ping"}):     # her veri uç noktası, eylem anahtarı dahil
        status, body, _ = srv("GET", path)
        assert status == 401 and b"gizli" not in body and sysdash.TOKEN.encode() not in body, path
    for path in sysdash.POST_ROUTES:                          # eylem anahtarı bilinse bile
        assert srv("POST", path, {}, srv.token)[0] == 401, path
    assert srv.ran == []
    assert srv("POST", "/api/auth/set", {"new": "0000", "remove": True}, srv.token)[0] == 401
    assert srv("POST", "/api/auth/touch", {}, srv.token)[0] == 401
    # sahte / tahmin edilmiş çerez de işe yaramaz
    assert srv("GET", "/api/overview", cookie=f"gozcu_s{sysdash.PORT}=uydurma")[0] == 401
    assert srv("GET", "/api/ping")[0] == 200                  # yalnızca "çalışıyor mu" ve kilit durumu açık
    st = json.loads(srv("GET", "/api/auth")[1])
    assert st["enabled"] and not st["authed"] and "hash" not in st


def test_login_gives_httponly_cookie_and_unlocks(srv):
    srv.pa.set_pin("4821")
    login = {"X-Gozcu": "1"}
    assert srv("POST", "/api/auth/login", {"pin": "4821"})[0] == 403                       # özel başlık yok
    assert srv("POST", "/api/auth/login", {"pin": "4821"}, {**login, "Origin": "https://kotu.example"})[0] == 403
    status, body, cookie = srv("POST", "/api/auth/login", {"pin": "0000"}, login)
    assert status == 200 and json.loads(body)["ok"] is False and not cookie
    status, body, cookie = srv("POST", "/api/auth/login", {"pin": "4821"}, login)
    assert json.loads(body)["ok"] is True and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    ck = cookie.split(";")[0]
    assert srv("GET", "/api/overview", cookie=ck)[0] == 200
    assert sysdash.TOKEN.encode() in srv("GET", "/", cookie=ck)[1]
    assert srv("POST", "/api/quit", {}, cookie=ck)[0] == 403                               # oturum var, eylem anahtarı yok
    assert srv("POST", "/api/quit", {}, srv.token, cookie=ck)[0] == 200 and srv.ran == ["quit"]
    assert srv("POST", "/api/auth/lock", {}, srv.token, cookie=ck)[0] == 200
    assert srv("GET", "/api/overview", cookie=ck)[0] == 401                                # kilitlendikten sonra aynı çerez geçersiz


def test_bruteforce_over_http_is_throttled(srv):
    srv.pa.set_pin("4821")
    login = {"X-Gozcu": "1"}
    for _ in range(auth.FREE_TRIES):
        srv("POST", "/api/auth/login", {"pin": "0000"}, login)
    status, body, cookie = srv("POST", "/api/auth/login", {"pin": "4821"}, login)
    d = json.loads(body)
    assert d["ok"] is False and d["wait"] > 0 and not cookie
    assert b"__WAIT__" not in srv("GET", "/")[1]
