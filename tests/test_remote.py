"""Telegram'dan uzaktan müdahale: belirteçler, yetki, sınırlar ve sahte Telegram API ile uçtan uca akış (gerçek bota hiçbir şey gitmez)."""
import json
import subprocess
import sys
import time
import urllib.parse

import psutil
import pytest

import notify
import remote


# ---------------------------------------------------------------- belirteçler
class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def test_token_is_single_use_and_random():
    ts = remote.TokenStore(clock=Clock())
    a, b = ts.issue("mute", {"name": "x"}), ts.issue("mute", {"name": "x"})
    assert a != b and len(a) >= 16
    assert ts.take(a)["payload"] == {"name": "x"}
    assert ts.take(a) is None                              # ikinci kullanım yok
    assert ts.peek(a) == (None, "yok")


def test_token_expires_after_30_minutes():
    clk = Clock()
    ts = remote.TokenStore(clock=clk)
    tok = ts.issue("netcut", {"minutes": 15})
    clk.t += remote.TTL - 1
    assert ts.peek(tok)[0] is not None
    clk.t += 2
    assert ts.peek(tok) == (None, "süresi doldu")
    assert ts.take(tok) is None


def test_only_narrow_actions_can_be_issued():
    ts = remote.TokenStore()
    for bad in ("kill", "fwdelete", "pin", "settings", "isolate", ""):
        with pytest.raises(ValueError):
            ts.issue(bad)
    assert set(remote.ALLOWED) == {"netcut", "suspend", "mute"}


def test_store_is_bounded():
    ts = remote.TokenStore()
    first = ts.issue("mute")
    for _ in range(remote.MAX_TOKENS + 5):
        ts.issue("mute")
    assert len(ts) <= remote.MAX_TOKENS and ts.peek(first)[0] is None


def test_limiter_allows_five_per_hour_then_recovers():
    clk = Clock()
    lim = remote.Limiter(clock=clk)
    assert [lim.allow() for _ in range(6)] == [True] * 5 + [False]
    assert lim.left() == 0
    clk.t += remote.LIMIT_WINDOW + 1
    assert lim.allow() and lim.left() == 4


def test_authorized_requires_registered_chat_and_sender():
    cq = {"from": {"id": 42}, "message": {"chat": {"id": 42}}}
    assert remote.authorized(cq, "42") and remote.authorized(cq, 42)
    assert not remote.authorized(cq, "43")                                 # başka sohbet
    assert not remote.authorized({"from": {"id": 7}, "message": {"chat": {"id": 42}}}, "42")      # özel sohbette başka kişi
    assert remote.authorized({"from": {"id": 7}, "message": {"chat": {"id": -100}}}, "-100")      # grup: sohbet yeter
    assert not remote.authorized({}, "42") and not remote.authorized({"from": {"id": 42}}, "42")
    assert not remote.authorized(cq, "") and not remote.authorized("x", "42")


def test_parse_data():
    assert remote.parse_data("g:abc-DEF_123456789") == "abc-DEF_123456789"
    for bad in ("", None, "x:abc", "g:", "g:a b", "g:../../x", "g:" + "a" * 60, "kill 123"):
        assert remote.parse_data(bad) is None


# ---------------------------------------------------------------- sahte Telegram
class Resp:
    def __init__(self, obj):
        self.b = json.dumps(obj).encode()

    def read(self):
        return self.b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeTelegram:
    def __init__(self):
        self.calls = []              # (yöntem, parametreler)
        self.updates = []            # getUpdates sonuçları (sırayla)
        self.fail_send = False

    def __call__(self, req, timeout=0):
        method = req.full_url.rsplit("/", 1)[1]
        params = dict(urllib.parse.parse_qsl(req.data.decode())) if req.data else {}
        self.calls.append((method, params))
        if method == "getUpdates":
            return Resp({"ok": True, "result": self.updates.pop(0) if self.updates else []})
        if method == "sendMessage" and self.fail_send:
            raise OSError("bağlantı yok")
        return Resp({"ok": True, "result": {"message_id": 1}})

    def of(self, method):
        return [p for m, p in self.calls if m == method]


@pytest.fixture
def tg(tmp_path):
    n = notify.Notifier(str(tmp_path / "telegram.json"), "BILGISAYAR")
    n.token, n.chat, n.enabled, n.remote = "123:ABC", "42", True, True
    fake = FakeTelegram()
    n.urlopen = fake
    audit, done = [], []
    n.on_audit = lambda lvl, msg: audit.append((lvl, msg))
    n.on_action = lambda action, payload: (done.append((action, payload)) or (True, f"{action} tamam"))
    n.make_buttons = lambda ev: [("İnterneti kes", "netcut", {"minutes": 15}), ("İşlemi askıya al", "suspend", {"pid": 4321, "name": "x.exe"}),
                                 ("Sustur", "mute", {"cat": "net", "name": "x.exe"})]
    n.fake, n.audit, n.done = fake, audit, done
    return n


def press(tg_, tok, sender=42, chat=42, cid="c1"):
    return {"id": cid, "from": {"id": sender}, "message": {"message_id": 9, "chat": {"id": chat}}, "data": remote.PREFIX + tok}


def issue(tg_, action="mute", payload=None):
    return tg_.tokens.issue(action, payload or {"cat": "net", "name": "x.exe"})


def test_buttons_carry_only_random_tokens_never_pid_or_command(tg):
    mk = json.loads(tg._markup({"pid": 4321, "msg": "m"}))
    datas = [b["callback_data"] for row in mk["inline_keyboard"] for b in row]
    assert len(datas) == 3 and all(d.startswith("g:") and len(d.encode()) <= 64 for d in datas)
    blob = json.dumps(mk)
    assert "4321" not in blob and "x.exe" not in blob and "suspend" not in blob and "netcut" not in blob
    assert len(tg.tokens) == 3


def test_no_buttons_when_remote_is_off(tg):
    tg.remote = False
    assert tg._markup({"pid": 1}) is None and len(tg.tokens) == 0


def test_alert_message_is_sent_with_inline_keyboard(tg):
    import queue
    tg.q = queue.Queue()
    tg.q.put({"level": "high", "msg": "uyari", "t": 1.0, "pid": 4321})
    tg.q.put(None)
    orig = tg.q.get
    n = {"i": 0}

    def get(timeout=None):
        n["i"] += 1
        if n["i"] > 1:
            raise SystemExit
        return orig()
    tg.q.get = get
    with pytest.raises(SystemExit):
        tg.run()
    sent = tg.fake.of("sendMessage")
    assert len(sent) == 1 and "reply_markup" in sent[0] and "uyari" in sent[0]["text"]


def test_valid_press_runs_action_once_and_replies(tg):
    tok = issue(tg)
    assert tg.handle_callback(press(tg, tok)) == "ok"
    assert tg.done == [("mute", {"cat": "net", "name": "x.exe"})]
    assert tg.fake.of("answerCallbackQuery") and tg.fake.of("sendMessage")[-1]["text"].startswith("✅")
    assert tg.fake.of("sendMessage")[-1]["reply_to_message_id"] == "9"
    assert any("uzaktan eylem (mute)" in m for _, m in tg.audit)
    # aynı düğmeye tekrar basış
    assert tg.handle_callback(press(tg, tok, cid="c2")).startswith("belirteç")
    assert len(tg.done) == 1


def test_press_from_other_chat_or_person_is_rejected_without_action(tg):
    tok = issue(tg)
    assert tg.handle_callback(press(tg, tok, sender=7, chat=7)) == "yetkisiz"      # başka sohbet
    assert tg.handle_callback(press(tg, tok, sender=7, chat=42)) == "yetkisiz"     # aynı sohbet, başka kişi (özel sohbet)
    assert tg.done == [] and len(tg.tokens) == 1                                   # belirteç harcanmadı
    assert tg.fake.of("sendMessage") == []                                        # yabancıya bilgi verilmez, yalnızca düğme yanıtı
    assert any("reddedildi" in m for _, m in tg.audit)


def test_forged_or_unknown_data_is_ignored(tg):
    for data in ("g:yokboyleBirBelirtec123", "suspend 4321", "g:", "g:../..", None):
        cq = {"id": "x", "from": {"id": 42}, "message": {"chat": {"id": 42}}, "data": data}
        assert tg.handle_callback(cq).startswith("belirteç")
    assert tg.done == []


def test_expired_token_is_refused(tg):
    clk = Clock()
    tg.tokens = remote.TokenStore(clock=clk)
    tok = issue(tg)
    clk.t += remote.TTL + 5
    assert tg.handle_callback(press(tg, tok)) == "belirteç süresi doldu"
    assert tg.done == []


def test_hourly_limit_stops_the_sixth_action_but_keeps_its_token(tg):
    for i in range(5):
        assert tg.handle_callback(press(tg, issue(tg), cid=f"c{i}")) == "ok"
    tok = issue(tg)
    assert tg.handle_callback(press(tg, tok, cid="c6")) == "sınır"
    assert len(tg.done) == 5 and tg.tokens.peek(tok)[0] is not None
    assert any("saatlik sınır" in m for _, m in tg.audit)


def test_netcut_is_announced_before_it_runs(tg):
    order = []
    tg.on_action = lambda a, p: (order.append("eylem") or (True, "kesildi"))
    orig = tg._call

    def spy(token, method, params=None, timeout=15):
        order.append(method + (":" + params["text"][:2] if method == "sendMessage" else ""))
        return orig(token, method, params, timeout)
    tg._call = spy
    tg.handle_callback(press(tg, tg.tokens.issue("netcut", {"minutes": 15})))
    assert order[0] == "answerCallbackQuery" and order[1].startswith("sendMessage") and order[2] == "eylem"
    ann = tg.fake.of("sendMessage")[0]["text"]
    assert "15" in ann and "kesiliyor" in ann


def test_reply_failure_does_not_break_flow(tg):
    tg.fake.fail_send = True                               # internet kesildi
    assert tg.handle_callback(press(tg, issue(tg))) == "ok"
    assert tg.done and any("uzaktan eylem" in m for _, m in tg.audit)


def test_action_exception_is_reported_not_raised(tg):
    def boom(a, p):
        raise RuntimeError("patladi")
    tg.on_action = boom
    assert tg.handle_callback(press(tg, issue(tg))) == "hata"
    assert tg.fake.of("sendMessage")[-1]["text"].startswith("⚠️")


# ---------------------------------------------------------------- uzun yoklama
def cb_update(uid, tok):
    return {"update_id": uid, "callback_query": press(None, tok, cid=f"u{uid}")}


def test_poll_first_discards_stale_updates_then_processes_new(tg):
    tok = issue(tg)
    tg.fake.updates = [[{"update_id": 50, "callback_query": press(tg, "eskiBelirtec123456")}], [cb_update(51, tok)]]
    assert tg.poll_once() == 0 and tg._offset == 51                            # eski basış atıldı, işlenmedi
    assert tg.done == []
    assert tg.poll_once() == 1 and tg._offset == 52 and len(tg.done) == 1
    gets = tg.fake.of("getUpdates")
    assert gets[0]["offset"] == "-1" and gets[1]["offset"] == "51"
    assert all(json.loads(g["allowed_updates"]) == ["callback_query"] for g in gets)     # yalnızca düğme basışları istenir


def test_poll_ignores_non_callback_updates(tg):
    tg._offset = 10
    tg.fake.updates = [[{"update_id": 10, "message": {"text": "/kill"}}]]
    assert tg.poll_once() == 0 and tg._offset == 11 and tg.done == []


def test_remote_defaults_off_and_is_saved_separately(tmp_path):
    p = str(tmp_path / "telegram.json")
    n = notify.Notifier(p, "H")
    assert n.remote is False and n.status()["remote"] is False
    n.token, n.chat = "123:ABC", "42"
    ok, err = n.configure(token="", chat="42", min_level="high", enabled=True, remote_on=True)
    # (token boş: kayıtlı olan kullanılır; getMe çağrılmaz)
    assert ok, err
    assert notify.Notifier(p, "H").remote is True            # kalıcı: yeniden başlatınca korunur
    n.disable()
    assert n.remote is False


# ---------------------------------------------------------------- sysdash eylemleri
@pytest.fixture(scope="module")
def sd():
    import sysdash
    return sysdash


def test_suspend_verifies_identity_and_protected(sd):
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        p = psutil.Process(child.pid)
        name = p.name()
        # yanlış oluşturulma zamanı = PID yeniden kullanılmış: dokunulmaz
        ok, text = sd._tg_action("suspend", {"pid": child.pid, "name": name, "created": p.create_time() - 500})
        assert not ok and "aynı işlem değil" in text and p.status() != psutil.STATUS_STOPPED
        # yanlış ad
        ok, _ = sd._tg_action("suspend", {"pid": child.pid, "name": "baska.exe", "created": p.create_time()})
        assert not ok
        # doğru kimlik
        ok, text = sd._tg_action("suspend", {"pid": child.pid, "name": name, "created": p.create_time()})
        assert ok
        for _ in range(40):          # askıya alma durumu işlem listesine hemen yansımayabilir (yük altında gecikir)
            if p.status() == psutil.STATUS_STOPPED:
                break
            time.sleep(0.05)
        assert p.status() == psutil.STATUS_STOPPED
        p.resume()
    finally:
        child.kill()
        child.wait()


def test_suspend_refuses_protected_and_system_pids(sd):
    assert not sd._tg_action("suspend", {"pid": 4, "name": "System", "created": 0})[0]
    assert not sd._tg_action("suspend", {"pid": 999999, "name": "lsass.exe", "created": 0})[0]
    import os
    assert not sd._tg_action("suspend", {"pid": os.getpid(), "name": "python.exe", "created": 0})[0]
    assert not sd._tg_action("suspend", {"pid": "1", "name": "x", "created": 0})[0]          # sayı olmayan pid


def test_unknown_and_dangerous_actions_do_nothing(sd):
    for a in ("kill", "fw_delete", "pin", "settings", "quit"):
        ok, text = sd._tg_action(a, {"pid": 1})
        assert not ok and "Bilinmeyen" in text


def test_buttons_only_offer_three_safe_actions_and_skip_protected(sd):
    ev = {"pid": None, "cat": "net", "name": "ornek.exe", "msg": "m"}
    acts = [b[1] for b in sd._tg_buttons(ev)]
    assert acts == ["netcut", "mute"]
    assert {b[1] for b in sd._tg_buttons({"pid": 1, "cat": "c", "name": "n"})} <= {"netcut", "suspend", "mute"}
    assert sd._tg_buttons({"msg": "x"})[0][1] == "netcut" and len(sd._tg_buttons({"msg": "x"})) == 1


def test_netcut_without_admin_reports_error_instead_of_raising(sd, monkeypatch):
    monkeypatch.setattr(sd, "ADMIN", False)
    ok, text = sd._tg_action("netcut", {})
    assert not ok and "yönetici" in text


# ---------------------------------------------------------------- sohbet kimliğinin otomatik bulunması
def _auto(tmp_path, updates):
    n = notify.Notifier(str(tmp_path / "telegram.json"), "H")
    n.token = "123:ABC"
    fake = FakeTelegram()
    fake.updates = [updates(n.pair_code)]
    n.urlopen = fake
    return n, n.configure(token="", chat="", min_level="high", enabled=True, remote_on=True)


def test_auto_chat_requires_pairing_code_in_private_chat(tmp_path):
    n, (ok, err) = _auto(tmp_path, lambda code: [
        {"update_id": 1, "message": {"chat": {"id": 111, "type": "private"}, "from": {"id": 111}, "text": f"/start {code}"}},
        {"update_id": 2, "message": {"chat": {"id": 333, "type": "private"}, "from": {"id": 333}, "text": "/start"}},
        {"update_id": 3, "message": {"chat": {"id": -100222, "type": "supergroup"}, "from": {"id": 999},
                                     "text": f"/start {code}"}},
    ])
    assert ok, err
    assert n.chat == "111"                                   # en yeni güncelleme değil, kodu yazan özel sohbet


def test_auto_chat_rejects_strangers_groups_and_channels(tmp_path):
    n, (ok, err) = _auto(tmp_path, lambda code: [
        {"update_id": 1, "message": {"chat": {"id": 333, "type": "private"}, "from": {"id": 333}, "text": "/start"}},
        {"update_id": 2, "message": {"chat": {"id": 444, "type": "private"}, "from": {"id": 444}, "text": "/start 000000x"}},
        {"update_id": 3, "my_chat_member": {"chat": {"id": -100222, "type": "supergroup"}, "from": {"id": 999}}},
        {"update_id": 4, "channel_post": {"chat": {"id": -100555, "type": "channel"}, "text": f"{code}"}},
    ])
    assert not ok and "/start" in err and n.chat == "" and n.remote is False


def test_pairing_code_changes_after_use(tmp_path):
    used = []
    n, (ok, _) = _auto(tmp_path, lambda code: used.append(code) or [
        {"update_id": 1, "message": {"chat": {"id": 111, "type": "private"}, "text": f"/start {code}"}}])
    assert ok and n.chat == "111" and len(n.pair_code) == 6 and n.status()["pair_code"] == n.pair_code
    assert n.pair_code != used[0]                            # aynı kod ikinci kez işe yaramaz
