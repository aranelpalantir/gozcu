"""Önemli uyarılar yolda kaybolmasın: süreli internet kesme, susturma kapsamı, Telegram sınırı / bağlantı kopması, imza tazeliği."""
import io
import json
import time
import urllib.error

import pytest

import notify
import sysdash


@pytest.fixture
def mon(monkeypatch, tmp_path):
    m = sysdash.Monitor()
    monkeypatch.setattr(sysdash, "MON", m)
    monkeypatch.setattr(sysdash, "NOTIFY", None)
    monkeypatch.setattr(sysdash, "SUPPRESS", {})
    monkeypatch.setattr(sysdash, "SUP_FILE", str(tmp_path / "suppress.json"))
    monkeypatch.setattr(sysdash, "ALERT_LOG", str(tmp_path / "alerts.jsonl"))
    return m


def msgs(m):
    return [a["msg"] for a in m.alerts]


# ---------------------------------------------------------------- süreli internet kesme
@pytest.fixture
def cut(mon, monkeypatch, tmp_path):
    """Sahte güvenlik duvarı: kural sayısı `fw["n"]`; `fw["stuck"]` ise silme işe yaramaz, `fw["err"]` ise sorgu hata verir."""
    fw = {"n": 0, "stuck": False, "err": False, "add_fails": False}

    def run_ps(script, timeout=0, env_extra=None):
        if "New-NetFirewallRule" in script:
            if fw["add_fails"]:
                return 1, "", "eklenemedi"
            fw["n"] += 1
            return 0, "", ""
        if "Remove-NetFirewallRule" in script and not fw["stuck"]:
            fw["n"] = 0
        return 0, "hata" if fw["err"] else str(fw["n"]), ""
    monkeypatch.setattr(sysdash, "run_ps", run_ps)
    monkeypatch.setattr(sysdash, "ADMIN", True)
    monkeypatch.setattr(sysdash, "need_admin", lambda: None)
    monkeypatch.setattr(sysdash, "auto_backup", lambda r: None)
    monkeypatch.setitem(sysdash.CACHE, "fw_rules", type("C", (), {"get": lambda self, force=False: ([], "")})())
    monkeypatch.setattr(sysdash, "NETCUT", {"on": False, "until": 0})
    monkeypatch.setattr(sysdash, "NETCUT_FILE", str(tmp_path / "netcut.json"))
    monkeypatch.setattr(sysdash, "_netcut_next", 0.0)
    return fw


def restart(monkeypatch):
    monkeypatch.setattr(sysdash, "NETCUT", {"on": False, "until": 0})
    monkeypatch.setattr(sysdash, "_netcut_next", 0.0)
    return sysdash._netcut_load()


def test_timed_netcut_reopens_after_restart(cut, mon, monkeypatch, tmp_path):
    assert sysdash.post_netcut({"enable": True, "minutes": 15})["ok"] and cut["n"] == 2
    until = sysdash.NETCUT["until"]
    assert restart(monkeypatch) and sysdash.netcut_status()
    assert sysdash.NETCUT == {"on": True, "until": until}
    sysdash._netcut_expire(until - 1)
    assert cut["n"] == 2                                     # süre dolmadan dokunma
    sysdash._netcut_expire(until + 1)
    assert cut["n"] == 0 and not sysdash.NETCUT["on"] and not (tmp_path / "netcut.json").exists()


def test_netcut_retries_until_rule_is_really_gone(cut, mon):
    sysdash.post_netcut({"enable": True, "minutes": 1})
    t = sysdash.NETCUT["until"] + 1
    cut["stuck"] = True
    sysdash._netcut_expire(t)
    assert sysdash.NETCUT["on"] and "silinemedi" in msgs(mon)[0]
    assert not any("yeniden açıldı" in e["msg"] for e in mon.events)
    cut["stuck"] = False
    sysdash._netcut_expire(t + 1)
    assert cut["n"] == 2                                     # bekleme süresi dolmadı
    sysdash._netcut_expire(t + sysdash.NETCUT_RETRY + 1)
    assert cut["n"] == 0 and not sysdash.NETCUT["on"]


def test_unreadable_rules_do_not_forget_the_end_time(cut):
    sysdash.post_netcut({"enable": True, "minutes": 5})
    until = sysdash.NETCUT["until"]
    cut["err"] = True
    assert sysdash.netcut_status() is False
    assert sysdash.NETCUT == {"on": True, "until": until} and sysdash._netcut_load()


def test_netcut_expiry_without_admin_warns_and_keeps_record(cut, mon, monkeypatch):
    sysdash.post_netcut({"enable": True, "minutes": 5})
    monkeypatch.setattr(sysdash, "ADMIN", False)
    sysdash._netcut_expire(sysdash.NETCUT["until"] + 1)
    assert cut["n"] == 2 and "yönetici" in msgs(mon)[0] and sysdash._netcut_load()


def test_manual_reopen_and_failed_cut_clear_the_record(cut, tmp_path):
    sysdash.post_netcut({"enable": True, "minutes": 0})
    assert sysdash._netcut_load() and sysdash.NETCUT["until"] == 0          # süresiz kesinti de kayıtlıdır
    assert sysdash.post_netcut({"enable": False})["ok"] and not (tmp_path / "netcut.json").exists()
    cut["add_fails"] = True
    assert not sysdash.post_netcut({"enable": True, "minutes": 5})["ok"]
    assert not sysdash.NETCUT["on"] and not (tmp_path / "netcut.json").exists()


def test_rule_command_timeout_does_not_make_the_cut_permanent(cut, monkeypatch):
    real = sysdash.run_ps

    def slow(script, **kw):
        if "Inbound" in script or "Remove-" in script:
            raise TimeoutError
        return real(script, **kw)
    monkeypatch.setattr(sysdash, "run_ps", slow)
    assert not sysdash.post_netcut({"enable": True, "minutes": 15})["ok"]
    assert cut["n"] == 1 and sysdash.NETCUT["on"] and sysdash.NETCUT["until"]
    monkeypatch.setattr(sysdash, "run_ps", real)
    sysdash._netcut_expire(time.time() + 1)
    assert cut["n"] == 0 and not sysdash.NETCUT["on"]


def test_failed_cut_with_broken_firewall_service_is_not_shown_as_cut(cut, tmp_path):
    cut["add_fails"] = cut["err"] = True
    assert not sysdash.post_netcut({"enable": True, "minutes": 5})["ok"]
    assert not sysdash.NETCUT["on"] and not (tmp_path / "netcut.json").exists()


def test_clock_moved_back_does_not_extend_the_cut(cut, monkeypatch):
    sysdash.post_netcut({"enable": True, "minutes": 15})
    now, mono = time.time() - 3 * 3600, time.monotonic()
    monkeypatch.setattr(sysdash.time, "time", lambda: now)
    sysdash._netcut_expire(now)
    assert cut["n"] == 2
    restart(monkeypatch)
    assert sysdash.NETCUT["until"] <= now + 15 * 60
    monkeypatch.setattr(sysdash.time, "monotonic", lambda: mono + 15 * 60 + 5)
    sysdash._netcut_expire(now)
    assert cut["n"] == 0


def test_status_query_backs_off_while_it_keeps_failing(cut, monkeypatch):
    class Stop(BaseException):
        pass
    clock, calls = [1000.0], []
    cut["err"] = True
    real = sysdash.netcut_status
    monkeypatch.setattr(sysdash, "fw_stamp", lambda: (1,))
    monkeypatch.setattr(sysdash, "netcut_status", lambda: calls.append(clock[0]) or real())
    monkeypatch.setattr(sysdash.time, "time", lambda: clock[0])

    def sleep(s):
        clock[0] += s
        if clock[0] > 4600:
            raise Stop
    monkeypatch.setattr(sysdash.time, "sleep", sleep)
    with pytest.raises(Stop):
        sysdash._netcut_loop()
    assert 4 <= len(calls) <= 9                              # bir saatte; eskiden her 10 saniyede bir


# ---------------------------------------------------------------- susturma
def mute(a, **kw):
    return sysdash.post_suppress_add({"cat": a["cat"], "name": a["name"], "parent": a.get("parent"), "level": a["level"],
                                      "item": a.get("item"), "example": a["msg"], **kw})


def test_muting_one_certificate_keeps_the_others(mon):
    mon.add_alert_cool(("rootca", "Kök|AA"), 300, "warn", "A eklendi", name="kök sertifika")
    assert mute(mon.alerts[0])["ok"] and not mon.alerts
    mon.add_alert_cool(("rootca", "Kök|AA"), 0, "warn", "A yine", name="kök sertifika")
    mon.add_alert_cool(("rootca", "Kök|BB"), 300, "warn", "B eklendi", name="kök sertifika")
    assert msgs(mon) == ["B eklendi"]
    assert not sysdash.post_suppress_add({"cat": "rootca", "name": "kök sertifika"})["ok"]     # konu yoksa bütün tür kapanmaz


def test_warn_mute_does_not_cover_high(mon):
    mon.add_alert_cool(("ransom", "mass", "x.exe"), 0, "warn", "toplu değişiklik", name="x.exe")
    mute(mon.alerts[0])
    mon.add_alert_cool(("ransom", "mass", "x.exe"), 0, "warn", "yine", name="x.exe")
    mon.add_alert_cool(("ransom", "ext", "x.exe"), 0, "high", "ŞÜPHE", name="x.exe")
    assert msgs(mon) == ["ŞÜPHE"]
    mute(mon.alerts[0])
    assert mon.add_alert_cool(("ransom", "ext", "x.exe"), 0, "high", "yine", name="x.exe") is None


def test_short_high_mute_does_not_replace_permanent_warn_mute(mon, monkeypatch):
    w = {"cat": "ransom", "name": "x.exe", "level": "warn", "msg": ""}
    mute(w)
    mute({**w, "level": "high"}, days=1)
    mute(w, days=1)                                          # eski bir mesajdaki düğme: süresiz kural kısalmaz
    sysdash.SUPPRESS.clear()
    sysdash._sup_load()
    assert sysdash.is_suppressed("ransom", "x.exe", "", "high")
    now = time.time()
    monkeypatch.setattr(sysdash.time, "time", lambda: now + 86400 + 5)
    assert sysdash.is_suppressed("ransom", "x.exe", "", "warn") and not sysdash.is_suppressed("ransom", "x.exe", "", "high")


def test_muted_connections_do_not_flood_the_history(mon):
    mute({"cat": "inpub", "name": "t.exe", "level": "warn", "msg": ""})
    for i in range(50):
        mon.add_alert(("inpub", 1, f"203.0.113.{i}", 80), "warn", "gelen", name="t.exe")
    assert not mon.alerts and len(sysdash._alert_rows(1, muted=True)) == 1


def test_mute_expires_and_survives_reload(mon, monkeypatch):
    mon.add_alert(("unsigned", "c:/t.exe"), "warn", "m", name="T.exe")
    mute(mon.alerts[0], days=1)
    sysdash.SUPPRESS.clear()
    sysdash._sup_load()
    assert sysdash.is_suppressed("unsigned", "t.exe", "", "warn")
    now = time.time()
    monkeypatch.setattr(sysdash.time, "time", lambda: now + 86400 + 5)
    assert not sysdash.is_suppressed("unsigned", "t.exe", "", "warn") and not sysdash.api_suppress({})["rules"]
    assert not mute({"cat": "c", "name": "n", "level": "warn", "msg": ""}, days="x")["ok"]


def test_item_mute_can_be_removed_with_the_key_shown_in_the_panel(mon):
    mon.add_alert(("lan", "AA:BB"), "warn", "cihaz", name="yerel ağ")
    mute(mon.alerts[0])
    assert sysdash.post_suppress_remove({"key": sysdash.api_suppress({})["rules"][0]["key"]})["ok"] and not sysdash.SUPPRESS


def test_old_rules_stay_valid_and_are_announced_once(mon):
    with open(sysdash.SUP_FILE, "w", encoding="utf-8") as f:
        json.dump([{"cat": "rootca", "name": "kök sertifika", "parent": "", "key": "rootca|kök sertifika", "t": 1, "example": ""}], f)
    sysdash._sup_load()
    assert sysdash.is_suppressed("rootca", "kök sertifika", "", "high", "Kök|CC")
    sysdash._sup_notice_old()
    assert len(mon.alerts) == 1 and "Susturulanlar" in msgs(mon)[0]
    mon.alert_keys.clear()
    sysdash._sup_notice_old()
    assert len(mon.alerts) == 1


def test_muted_alerts_are_kept_in_history_but_not_counted(mon):
    mon.add_alert(("unsigned", "c:/t.exe"), "warn", "ilk", name="T.exe")
    mute(mon.alerts[0])
    for _ in range(3):
        mon.add_alert(("unsigned", "c:/t.exe"), "warn", "sonra", name="T.exe")
    assert [r["msg"] for r in sysdash._alert_rows(1)] == ["ilk"]
    assert [(r["msg"], r.get("sup")) for r in sysdash._alert_rows(1, muted=True)] == [("ilk", None), ("sonra", True)]


def test_trim_keeps_real_alerts_over_muted_ones(mon):
    with open(sysdash.ALERT_LOG, "w", encoding="utf-8") as f:
        for i in range(12):
            f.write(json.dumps({"t": i, "msg": f"g{i}"}) + "\n")
        for i in range(50):
            f.write(json.dumps({"t": 100 + i, "msg": f"s{i}", "sup": True}) + "\n")
    sysdash.trim_alert_log(max_bytes=1, keep=12)
    got = [r["msg"] for r in map(json.loads, open(sysdash.ALERT_LOG, encoding="utf-8"))]
    assert got == [f"g{i}" for i in range(12)] + ["s48", "s49"]


# ---------------------------------------------------------------- güvenlik duvarı: kapat - aç - yeniden kapat
def test_firewall_turned_off_twice_alerts_twice(mon, monkeypatch):
    def prof(en):
        return [{"name": "Public", "enabled": en, "inAct": "Block", "outAct": "Allow"}]
    clock = [time.time()]
    monkeypatch.setattr(sysdash.time, "time", lambda: clock[0])
    state = prof("True")
    for en in ("False", "True", "False"):                    # 5 dakikadan kısa sürede yeniden kapatılsa da
        new = prof(en)
        sysdash._fw_report(*sysdash.fw_diff(sysdash._fw_snapshot([], state), [], new))
        state = new
        clock[0] += 20
    assert len(mon.alerts) == 2 and all(a["level"] == "high" for a in mon.alerts)


# ---------------------------------------------------------------- Telegram
@pytest.fixture
def tg(tmp_path, monkeypatch):
    n = notify.Notifier(str(tmp_path / "telegram.json"), "PC")
    n.token, n.chat, n.enabled, n.min = "1:A", "42", True, "warn"
    n.out, n.err = [], None

    def send(text, markup=None, reply_to=None):
        if n.err:
            raise n.err
        n.out.append(text)
    monkeypatch.setattr(n, "_send", send)
    return n


def ev(level, msg, t):
    return {"level": level, "msg": msg, "t": t}


def test_high_alert_gets_through_when_normal_ones_fill_the_limit(tg):
    for i in range(notify.RATE_MAX + 5):
        tg.handle(ev("warn", f"w{i}", 1000), 1000)
    assert len(tg.out) == notify.RATE_MAX and len(tg.held) == 5
    tg.handle(ev("high", "FİDYE", 1001), 1001)
    assert "FİDYE" in tg.out[-1]
    tg.flush(1002)
    assert len(tg.held) == 5                                 # sıradan uyarıların payı hâlâ dolu
    tg.flush(1000 + notify.RATE_WINDOW + 5)
    assert not tg.held and all(f"w{i}" in tg.out[-1] for i in range(10, 15))


def test_alerts_raised_offline_are_sent_when_the_connection_returns(tg):
    tg.err = OSError("bağlantı yok")
    tg.handle(ev("high", "gece", 1000), 1000)
    tg.handle(ev("warn", "sıradan", 1001), 1001)
    for t in range(1002, 1400, 5):
        tg.flush(t)
    assert not tg.out and len(tg.held) == 2 and tg.next_try <= 1400 + notify.BACKOFF_MAX
    tg.err = None
    tg.flush(1600)
    assert len(tg.out) == 1 and "gece" in tg.out[0] and "sıradan" in tg.out[0] and not tg.held


def test_permanent_rejection_is_not_retried_forever(tg):
    tg.err = notify.TelegramRejected("Forbidden: bot was blocked by the user")
    tg.handle(ev("high", "x", 1000), 1000)
    assert not tg.held and "blocked" in tg.last_err


def test_hold_list_is_bounded_and_prefers_high(tg):
    tg.err = OSError("yok")
    tg.handle(ev("high", "önemli", 1000), 1000)
    for i in range(notify.HOLD_MAX + 20):
        tg.handle(ev("warn", f"w{i}", 1001), 1001)
    assert len(tg.held) == notify.HOLD_MAX and tg.held[0]["msg"] == "önemli" and tg.lost == 21
    d = tg._digest(1002)[0]
    assert "önemli" in d and len(d) <= 3500 and f"{notify.HOLD_MAX + 21} uyarı" in d
    old = tg._digest(1000 + notify.HOLD_SECS + 5)[0]
    assert "önemli" in old and "w79" not in old              # gece boyu bekleyen: yüksek yazılır, sıradanlar yalnızca sayılır


def test_high_alerts_that_do_not_fit_go_out_in_the_next_digest(tg):
    tg.err = OSError("yok")
    for i in range(20):
        tg.handle(ev("high", f"[h{i}]", 1000 + i), 1000 + i)
    tg.err = None
    tg.flush(2000)
    assert len(tg.held) == 5 and "sonraki mesajda" in tg.out[0]
    tg.flush(2005)
    assert not tg.held and all(any(f"[h{i}]" in m for m in tg.out) for i in range(20))


@pytest.mark.parametrize("code,kalici", [(401, True), (403, True), (429, False), (502, False)])
def test_http_errors_are_classified(tmp_path, code, kalici):
    n = notify.Notifier(str(tmp_path / "t.json"), "PC")

    def opener(req, timeout=0):
        raise urllib.error.HTTPError("u", code, "x", {}, io.BytesIO(b'{"description": "aciklama"}'))
    n.urlopen = opener
    with pytest.raises(RuntimeError, match="aciklama") as e:
        n._call("1:A", "sendMessage")
    assert isinstance(e.value, notify.TelegramRejected) is kalici


# ---------------------------------------------------------------- imza
def test_signature_is_rechecked_when_the_file_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(sysdash, "SIG", {})
    monkeypatch.setattr(sysdash, "SIG_STAMP", {})
    monkeypatch.setattr(sysdash, "_sig_pending", set())
    f = tmp_path / "Arac.exe"
    f.write_bytes(b"imzali")
    p = str(f)
    sysdash._sig_store(p, {"s": "Valid", "n": "X"}, sysdash._file_stamp(p))
    sysdash.sig_request(p)
    assert sysdash.sig_of(p)["s"] == "Valid" and not sysdash._sig_pending
    f.write_bytes(b"baska bir dosya")
    sysdash.sig_request(p)
    assert sysdash.sig_of(p) is None and sysdash._sig_pending == {p}      # eski "imzalı" sonucu kullanılmaz


def test_signature_of_a_file_that_appears_later_is_checked(tmp_path, monkeypatch):
    monkeypatch.setattr(sysdash, "SIG", {})
    monkeypatch.setattr(sysdash, "SIG_STAMP", {})
    monkeypatch.setattr(sysdash, "_sig_pending", set())
    p = str(tmp_path / "gecici.exe")
    sysdash._sig_store(p, {"s": "Unknown", "n": ""}, sysdash._file_stamp(p))
    sysdash.sig_request(p)
    assert not sysdash._sig_pending                          # dosya yok: boşuna denetleme
    (tmp_path / "gecici.exe").write_bytes(b"yeni")
    sysdash.sig_request(p)
    assert sysdash._sig_pending == {p}


# ---------------------------------------------------------------- çalışma kimliği
def test_events_and_fwlog_carry_the_run_id(mon):
    assert sysdash.api_events({})["run"] == sysdash.api_fwlog({})["run"] == sysdash.RUN_ID
    sysdash.persist_alert({"t": time.time(), "level": "warn", "msg": "s", "sup": True})
    assert sysdash.api_alerthistory({"days": ["2"]})["rows"] == [] and len(sysdash.api_alerthistory({"muted": ["1"]})["rows"]) == 1
