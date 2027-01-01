"""
Gözcü - Telegram bildirimleri (istege bagli).

Bot belirteci (token) Windows DPAPI ile sifrelenip telegram.json'a yazilir: yalnizca bu Windows
kullanici hesabi cozebilir. Mesajlar yalnizca kullanicinin kendi botuna / sohbetine gider.

İsteğe bağlı (varsayılan kapalı) uzaktan müdahale: uyarı mesajlarının altına "interneti kes / işlemi askıya al / sustur" düğmeleri
eklenir ve basışlar getUpdates uzun yoklamasıyla alınır. Güvenlik kuralları remote.py'dedir (tek kullanımlık belirteç, süre sınırı,
yalnızca kayıtlı sohbet, saatlik eylem sınırı); eylemlerin kendisi sysdash.py'den bağlanır.
"""
import base64
import ctypes
import json
import os
import queue
import secrets
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from ctypes import wintypes as wt

import remote

API = "https://api.telegram.org/bot{token}/{method}"
ENTROPY = b"SysDash-telegram-v1"
RATE_MAX, RATE_WINDOW = 10, 600      # 10 dakikada en fazla 10 mesaj
HIGH_EXTRA = 10                      # yüksek öncelikliler için ek pay: sıradan uyarılar bunu tüketemez
HOLD_MAX = 60                        # gönderilemeyen / sınıra takılan uyarılardan bekletilen en çok sayı
HOLD_SECS = 6 * 3600                 # bundan eski sıradan uyarılar toplu mesajda yalnızca sayı olarak geçer
DIGEST_LINES = 15
BACKOFF, BACKOFF_MAX = 15, 120       # bağlantı yokken yeniden deneme aralığı (sn)
LEVELS = {"high": ("high",), "warn": ("high", "warn")}
ICON = {"high": "🔴", "warn": "🟠", "info": "🔵"}


class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data, protect):
    crypt = ctypes.windll.crypt32
    fn = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    fn.argtypes = [ctypes.POINTER(_BLOB), ctypes.c_void_p, ctypes.POINTER(_BLOB), ctypes.c_void_p,
                   ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_BLOB)]
    fn.restype = wt.BOOL
    buf = ctypes.create_string_buffer(data, len(data))
    ebuf = ctypes.create_string_buffer(ENTROPY, len(ENTROPY))
    inb = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    ent = _BLOB(len(ENTROPY), ctypes.cast(ebuf, ctypes.POINTER(ctypes.c_char)))
    out = _BLOB()
    ok = fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, 0, ctypes.byref(out))
    if not ok:
        raise OSError("DPAPI hatası")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)


class TelegramRejected(RuntimeError):
    """Telegram isteği kalıcı olarak reddetti (geçersiz token, engellenmiş bot...): yeniden denemek işe yaramaz."""


class Notifier(threading.Thread):
    def __init__(self, path, host):
        super().__init__(daemon=True)
        self.path, self.host = path, host
        self.token, self.chat = "", ""
        self.min, self.enabled = "high", False
        self.bot = ""
        self.remote = False                       # uzaktan müdahale düğmeleri (varsayılan kapalı)
        self.tokens, self.limiter = remote.TokenStore(), remote.Limiter()
        self.make_buttons = self.on_action = self.on_audit = None      # sysdash.py bağlar
        self.urlopen = urllib.request.urlopen     # testlerde sahte açıcı verilir
        self._offset = None
        self.pair_code = self._new_code()      # sohbet kimliği otomatik bulunurken bota yazılması gereken kod
        self.remote_err = ""
        self.q = queue.Queue(maxsize=200)
        self.sent_times = deque()              # (zaman, yüksek mi)
        self.held = []                         # bağlantı ya da sınır yüzünden bekleyen uyarılar (eskiden yeniye)
        self.lost = 0                          # bekleme listesi dolunca atılanlar
        self.fails, self.next_try = 0, 0.0
        self.last_ok, self.last_err, self.sent = 0.0, "", 0
        self.lock = threading.Lock()
        self.load()

    # ---- ayarlar
    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            if d.get("token"):
                self.token = _dpapi(base64.b64decode(d["token"]), False).decode("utf-8")
            self.chat = str(d.get("chat", ""))
            self.min = d.get("min", "high") if d.get("min") in LEVELS else "high"
            self.enabled = bool(d.get("enabled")) and bool(self.token and self.chat)
            self.bot = d.get("bot", "")
            self.remote = bool(d.get("remote")) and self.enabled
        except (OSError, ValueError):
            pass
        except Exception:
            traceback.print_exc()
            self.last_err = "Kayıtlı ayarlar çözülemedi (başka bir Windows hesabı?)"

    def _save(self):
        d = {"chat": self.chat, "min": self.min, "enabled": self.enabled, "bot": self.bot, "remote": self.remote}
        if self.token:
            d["token"] = base64.b64encode(_dpapi(self.token.encode("utf-8"), True)).decode()
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    @staticmethod
    def _new_code():
        return f"{secrets.randbelow(10 ** 6):06d}"

    def _find_chat(self, ups):
        """Eşleme kodunu yazan özel sohbeti bulur. Yalnızca birebir (private) sohbetten gelen ve panelde gösterilen
        kodu içeren mesaj kabul edilir: bota en son kim yazarsa yazsın, bir gruba / kanala eklense de bağlanmaz."""
        for u in reversed(ups):
            m = u.get("message") or {}
            chat = m.get("chat") or {}
            if chat.get("type") != "private" or not chat.get("id"):
                continue
            if self.pair_code in str(m.get("text") or "").split():
                return str(chat["id"])
        return ""

    def status(self):
        return {"configured": bool(self.token and self.chat), "has_token": bool(self.token), "chat": self.chat,
                "pair_code": self.pair_code,
                "enabled": self.enabled, "min": self.min, "bot": self.bot, "last_ok": self.last_ok,
                "last_err": self.last_err, "sent": self.sent, "remote": self.remote, "remote_err": self.remote_err,
                "remote_left": self.limiter.left(), "waiting": len(self.held)}

    # ---- Telegram API
    def _call(self, token, method, params=None, timeout=15):
        data = urllib.parse.urlencode(params or {}).encode()
        req = urllib.request.Request(API.format(token=token, method=method), data=data,
                                     headers={"User-Agent": "Gozcu"})
        try:
            with self.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(e.read().decode("utf-8")).get("description")
            except (ValueError, AttributeError, OSError):
                why = ""
            kind = TelegramRejected if 400 <= e.code < 500 and e.code not in (408, 429) else RuntimeError
            raise kind(why or f"HTTP {e.code}")
        except urllib.error.URLError as e:
            raise RuntimeError(f"Bağlantı kurulamadı: {e.reason}")

    def configure(self, token=None, chat=None, min_level=None, enabled=None, remote_on=None):
        """-> (ok, hata). Belirteç verilirse dogrulanir; sohbet kimligi bos ise getUpdates ile bulunur."""
        with self.lock:
            tok = (token or "").strip() or self.token
            if not tok:
                return False, "Bot belirteci (token) gerekli"
            if token and token.strip():
                try:
                    me = self._call(tok, "getMe")
                except RuntimeError as e:
                    return False, f"Token doğrulanamadı: {e}"
                self.bot = (me.get("result") or {}).get("username", "")
            ch = str(chat or "").strip() or self.chat
            if not ch:
                try:
                    ups = self._call(tok, "getUpdates", {"limit": 100, "allowed_updates": json.dumps(
                        ["message", "callback_query"])}).get("result", [])
                except RuntimeError as e:
                    return False, f"Sohbet kimliği aranamadı: {e}"
                ch = self._find_chat(ups)
                if not ch:
                    return False, (f"Sohbet bulunamadı. Telegram'da @{self.bot or 'botunuza'} birebir sohbette "
                                   f"/start {self.pair_code} yazın, sonra tekrar deneyin ya da Chat ID'yi elle girin.")
                self.pair_code = self._new_code()      # kod bir kez kullanılır
            self.token, self.chat = tok, ch
            if min_level in LEVELS:
                self.min = min_level
            if enabled is not None:
                self.enabled = bool(enabled)
            if remote_on is not None:
                self.remote = bool(remote_on)
            try:
                self._save()
            except Exception as e:
                return False, f"Ayarlar kaydedilemedi: {e}"
            return True, ""

    def disable(self):
        self.enabled = False
        self.remote = False
        try:
            self._save()
        except Exception:
            pass

    def _send(self, text, markup=None, reply_to=None):
        p = {"chat_id": self.chat, "text": text[:3500], "disable_web_page_preview": "true"}
        if markup:
            p["reply_markup"] = markup
        if reply_to:
            p["reply_to_message_id"] = reply_to
        return self._call(self.token, "sendMessage", p)

    def test(self):
        if not (self.token and self.chat):
            return False, "Önce ayarları kaydedin"
        try:
            self._send(f"✅ Gözcü test mesajı\nBilgisayar: {self.host}\nBildirimler çalışıyor.")
            self.last_ok, self.last_err = time.time(), ""
            return True, ""
        except Exception as e:
            self.last_err = str(e)
            return False, str(e)

    # ---- uyari kuyrugu
    def push(self, ev):
        if not self.enabled or ev.get("level") not in LEVELS.get(self.min, ()):
            return
        try:
            self.q.put_nowait(ev)
        except queue.Full:
            pass

    def _room(self, high, now):
        """Hız sınırında yer var mı? Sıradan uyarılar yüksek önceliklilerin ek payını kullanamaz."""
        while self.sent_times and now - self.sent_times[0][0] > RATE_WINDOW:
            self.sent_times.popleft()
        n = len(self.sent_times)
        return n < RATE_MAX + HIGH_EXTRA and (high or sum(1 for _, h in self.sent_times if not h) < RATE_MAX)

    def _try(self, text, markup, high, now):
        """-> "ok", "red" (kalıcı ret: bekletme) ya da "bekle" (bağlantı yok / geçici hata)."""
        try:
            self._send(text, markup)
        except TelegramRejected as e:
            self.last_err = str(e)
            return "red"
        except Exception as e:
            self.last_err = str(e)
            self.fails += 1
            self.next_try = now + min(BACKOFF_MAX, BACKOFF * 2 ** min(self.fails - 1, 5))
            return "bekle"
        self.sent_times.append((now, high))
        self.sent += 1
        self.fails, self.next_try = 0, 0.0
        self.last_ok, self.last_err = now, ""
        return "ok"

    def _hold(self, ev):
        if len(self.held) >= HOLD_MAX:         # önce en eski sıradan uyarı, hiç yoksa en eski yüksek öncelikli atılır
            self.held.pop(next((i for i, e in enumerate(self.held) if e.get("level") != "high"), 0))
            self.lost += 1
        self.held.append(ev)

    def handle(self, ev, now):
        """Yeni uyarı: yer varsa hemen gider, yoksa (sınır dolu / bağlantı yok) bekletilir, atılmaz."""
        high = ev.get("level") == "high"
        if self._room(high, now) and (high or not self.held):
            text = (f"{ICON.get(ev.get('level'), '')} Gözcü · {self.host}\n{ev.get('msg', '')}\n"
                    f"{time.strftime('%H:%M:%S', time.localtime(ev.get('t', now)))}")
            if self._try(text, self._markup(ev), high, now) != "bekle":
                return
        self._hold(ev)

    def _digest(self, now):
        """-> (bekleyenlerin toplu mesajı, mesajda yer alanlar). Eski uyarı üzerinden eylem yapılmasın diye düğme konmaz.
        Yüksek öncelikliler ne kadar eski olursa olsun iletisiyle yazılır; sığmayanlar sonraki mesaja kalır."""
        fresh = [e for e in self.held if e.get("level") == "high" or now - e.get("t", now) <= HOLD_SECS]
        show = sorted(fresh, key=lambda e: (e.get("level") != "high", -e.get("t", now)))[:DIGEST_LINES]
        show.sort(key=lambda e: e.get("t", now))
        later = sum(1 for e in self.held if e.get("level") == "high") - sum(1 for e in show if e.get("level") == "high")
        rest = len(self.held) - len(show) - later + self.lost
        lines = [f"📨 Gözcü · {self.host}", f"Zamanında gönderilemeyen {len(self.held) + self.lost} uyarı:"]
        for e in show:
            lines.append(f"{ICON.get(e.get('level'), '')} {time.strftime('%d.%m %H:%M', time.localtime(e.get('t', now)))} "
                         f"{str(e.get('msg', ''))[:190]}")
        if later:
            lines.append(f"({later} yüksek öncelikli uyarı sonraki mesajda)")
        if rest:
            lines.append(f"(+{rest} uyarı daha; ayrıntı için Gözcü paneline bakın)")
        return "\n".join(lines), show

    def flush(self, now):
        """Bekleyenleri, bağlantı ve sınır izin verdiğinde tek mesajda gönderir."""
        high = any(e.get("level") == "high" for e in self.held)
        if not self.held or now < self.next_try or not self._room(high, now):
            return
        text, show = self._digest(now)
        res = self._try(text, None, high, now)
        if res != "bekle":
            sent = {id(e) for e in show}
            self.held = [e for e in self.held if e.get("level") == "high" and id(e) not in sent] if res == "ok" else []
            self.lost = 0

    def run(self):
        while True:
            try:
                ev = self.q.get(timeout=5 if self.held else None)
            except queue.Empty:
                ev = None
            try:
                if not self.enabled:
                    self.held, self.lost = [], 0
                    continue
                if ev is not None:
                    self.handle(ev, time.time())
                    time.sleep(1.2)
                self.flush(time.time())
            except Exception:
                traceback.print_exc()

    # ---- uzaktan müdahale
    def _markup(self, ev):
        """Uyarı mesajının altındaki satır içi düğmeler (yalnızca uzaktan müdahale açıksa). Düğme verisi yalnızca rastgele bir
        belirteçtir; pid / komut düğmeye yazılmaz."""
        if not (self.remote and self.make_buttons):
            return None
        try:
            rows = []
            for label, action, payload in (self.make_buttons(ev) or [])[:3]:
                rows.append([{"text": label, "callback_data": remote.PREFIX + self.tokens.issue(action, payload)}])
            return json.dumps({"inline_keyboard": rows}) if rows else None
        except Exception:
            traceback.print_exc()
            return None

    def _audit(self, level, text):
        if self.on_audit:
            try:
                self.on_audit(level, text)
            except Exception:
                traceback.print_exc()

    def _answer(self, cid, text):
        try:
            self._call(self.token, "answerCallbackQuery", {"callback_query_id": cid, "text": str(text)[:180]})
        except Exception:
            pass

    def handle_callback(self, cq):
        """Bir düğme basışı. Sıra: yetki -> belirteç -> saatlik sınır -> belirteci tüket -> eylem -> sonucu yanıtla."""
        cid = cq.get("id")
        if not remote.authorized(cq, self.chat):
            self._audit("warn", "Telegram: kayıtlı olmayan sohbet / kişiden gelen düğme basışı reddedildi")
            self._answer(cid, "Bu düğme size ait değil")
            return "yetkisiz"
        tok = remote.parse_data(cq.get("data"))
        entry, why = self.tokens.peek(tok) if tok else (None, "yok")
        if entry is None:
            self._answer(cid, "Bu düğmenin süresi dolmuş ya da zaten kullanıldı")
            return "belirteç " + why
        if not self.limiter.allow():
            self._audit("warn", f"Telegram'dan uzaktan eylem reddedildi: saatlik sınır ({remote.LIMIT_MAX}) doldu")
            self._answer(cid, f"Saatlik uzaktan eylem sınırı ({remote.LIMIT_MAX}) doldu; panelden yapın")
            return "sınır"
        self.tokens.take(tok)
        action, payload = entry["action"], entry["payload"]
        msg_id = (cq.get("message") or {}).get("message_id")
        self._answer(cid, "Yapılıyor…")
        if action in remote.PRE_ANNOUNCE:       # eylem Telegram'ın kendi bağlantısını da kesebilir: önce bildir
            try:
                self._send(remote.PRE_ANNOUNCE[action].format(minutes=payload.get("minutes", "?")), reply_to=msg_id)
            except Exception:
                pass
        try:
            ok, text = self.on_action(action, payload) if self.on_action else (False, "Eylem bağlı değil")
        except Exception as e:
            ok, text = False, f"Hata: {e}"
        self._audit("warn" if ok else "info", f"Telegram'dan uzaktan eylem ({action}): {text}")
        try:
            self._send(("✅ " if ok else "⚠️ ") + text, reply_to=msg_id)
        except Exception:
            pass          # ör. internet kesildi: sonuç panelde olay olarak görünür
        return "ok" if ok else "hata"

    def poll_once(self, timeout=25):
        """Bir getUpdates uzun yoklaması; yalnızca düğme basışlarını işler. -> işlenen sayısı"""
        allowed = json.dumps(["callback_query"])
        if self._offset is None:          # açılışta bekleyen eski basışları at (belirteçleri zaten geçersiz)
            ups = self._call(self.token, "getUpdates",
                             {"offset": -1, "limit": 1, "timeout": 0, "allowed_updates": allowed}).get("result", [])
            self._offset = (max(u.get("update_id", 0) for u in ups) + 1) if ups else 0
            return 0
        res = self._call(self.token, "getUpdates", {"offset": self._offset, "timeout": timeout, "allowed_updates": allowed},
                         timeout=timeout + 15).get("result", [])
        n = 0
        for u in res:
            self._offset = max(self._offset, u.get("update_id", 0) + 1)
            cq = u.get("callback_query")
            if isinstance(cq, dict):
                n += 1
                try:
                    self.handle_callback(cq)
                except Exception:
                    traceback.print_exc()
        return n

    def _poll_loop(self):
        was = False
        while True:
            if not (self.remote and self.enabled and self.token and self.chat):
                was = False
                time.sleep(3)
                continue
            if not was:
                self._offset, was = None, True
            try:
                self.poll_once()
                self.remote_err = ""
            except Exception as e:
                self.remote_err = str(e)[:200]
                time.sleep(15)

    def start(self):
        super().start()
        threading.Thread(target=self._poll_loop, daemon=True).start()
