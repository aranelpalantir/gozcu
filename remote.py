"""
Gözcü - Telegram'dan uzaktan müdahale: güvenlik ilkeleri (saf mantık).

Kullanıcı Telegram penceresinden açarsa (varsayılan kapalı) uyarı mesajlarının altına satır içi düğmeler eklenir. Düğme basışları
Telegram'dan geri çağrı olarak gelir; bu modül o geri çağrının GÜVENLE kabul edilip edilmeyeceğini belirleyen parçaları taşır:

  * TokenStore: her düğmenin verisi o uyarıya özel, sunucuda tutulan, TEK KULLANIMLIK ve 30 dakikada süresi dolan rastgele bir
    belirteçtir. pid, komut ya da başka bir değer düğme verisine yazılmaz; eylemin ne olduğu yalnızca sunucuda bilinir.
  * Limiter: saatte en çok birkaç uzaktan eylem.
  * authorized(): geri çağrı yalnızca kayıtlı sohbetten gelirse kabul edilir.

Sunulan eylemler bilerek dar tutulur: interneti (süreli) kes, işlemi askıya al, uyarıyı sustur. Sonlandırma, kural silme, PIN ya da ayar
değiştirme gibi eylemler uzaktan HİÇBİR ZAMAN sunulmaz (ALLOWED dışındaki bir eylem belirteç olarak bile üretilemez).
"""
import secrets
import threading
import time
from collections import deque

TTL = 30 * 60                 # belirteç ömrü (sn)
MAX_TOKENS = 300
LIMIT_MAX, LIMIT_WINDOW = 5, 3600        # saatte en çok 5 uzaktan eylem
ALLOWED = ("netcut", "suspend", "mute")
# Eylem Telegram'ın kendi bağlantısını da kesebilir: sonucu beklemeden önce bildirilir
PRE_ANNOUNCE = {"netcut": "⏳ İnternet erişimi kesiliyor ({minutes} dk sonra otomatik açılacak). Bağlantı kesileceği için sonuç "
                          "buraya ulaşmayabilir; panelde olay olarak görünür."}
PREFIX = "g:"                 # callback_data = "g:" + belirteç (Telegram sınırı 64 bayt)


class TokenStore:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.lock = threading.Lock()
        self.d = {}           # belirteç -> {"action", "payload", "exp"}

    def issue(self, action, payload=None):
        if action not in ALLOWED:
            raise ValueError("izin verilmeyen uzaktan eylem: " + str(action))
        now = self.clock()
        with self.lock:
            for k in [k for k, v in self.d.items() if v["exp"] < now]:
                del self.d[k]
            while len(self.d) >= MAX_TOKENS:
                del self.d[next(iter(self.d))]            # en eskiyi at
            tok = secrets.token_urlsafe(12)
            self.d[tok] = {"action": action, "payload": dict(payload or {}), "exp": now + TTL}
            return tok

    def peek(self, tok):
        """-> (kayıt, hata): hata "yok" (bilinmiyor / kullanılmış) ya da "süresi doldu"."""
        with self.lock:
            e = self.d.get(tok)
            if e is None:
                return None, "yok"
            if e["exp"] < self.clock():
                del self.d[tok]
                return None, "süresi doldu"
            return e, ""

    def take(self, tok):
        """Belirteci tüketir (tek kullanım). -> kayıt ya da None"""
        e, err = self.peek(tok)
        if e is None:
            return None
        with self.lock:
            return self.d.pop(tok, None)

    def __len__(self):
        return len(self.d)


class Limiter:
    def __init__(self, maximum=LIMIT_MAX, window=LIMIT_WINDOW, clock=time.time):
        self.maximum, self.window, self.clock = maximum, window, clock
        self.t = deque()
        self.lock = threading.Lock()

    def _trim(self, now):
        while self.t and now - self.t[0] > self.window:
            self.t.popleft()

    def left(self):
        with self.lock:
            self._trim(self.clock())
            return max(0, self.maximum - len(self.t))

    def allow(self):
        """Hak varsa bir tane harcar -> True."""
        with self.lock:
            now = self.clock()
            self._trim(now)
            if len(self.t) >= self.maximum:
                return False
            self.t.append(now)
            return True


def authorized(callback, chat):
    """Geri çağrı kayıtlı sohbetten mi geldi? Mesajın sohbeti kayıtlı sohbetle aynı olmalı; özel sohbette (pozitif kimlik) ayrıca
    basan kişinin kimliği de aynı olmalıdır."""
    try:
        msg_chat = str(((callback.get("message") or {}).get("chat") or {}).get("id"))
        sender = str((callback.get("from") or {}).get("id"))
    except AttributeError:
        return False
    chat = str(chat or "")
    if not chat or msg_chat != chat:
        return False
    if not chat.startswith("-") and sender != chat:
        return False
    return True


def parse_data(data):
    """callback_data -> belirteç ya da None."""
    data = str(data or "")
    if not data.startswith(PREFIX) or not (4 <= len(data) <= 40):
        return None
    tok = data[len(PREFIX):]
    return tok if all(c.isalnum() or c in "-_" for c in tok) else None
