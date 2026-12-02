"""
Gözcü - PIN ile panel kilidi.

Denetim tarayıcıda değil sunucuda yapılır: PIN açıkken geçerli oturumu olmayan hiçbir istek veri alamaz,
eylem çalıştıramaz; panelin sayfası bile gönderilmez, yerine veri içermeyen küçük bir kilit sayfası gider.
Bu yüzden tarayıcının geliştirici araçlarıyla (F12) atlatılacak bir şey yoktur.

  - PIN'in kendisi saklanmaz; tuzlanmış PBKDF2 özeti saklanır.
  - Doğru PIN'den sonra tarayıcıya HttpOnly + SameSite=Strict oturum çerezi verilir (JavaScript okuyamaz).
  - Oturum, kullanıcı etkinliği olmadan `idle_min` dakika geçince düşer (arka plandaki yenilemeler uzatmaz).
  - Yanlış denemelerde bekleme süresi katlanarak artar (kaba kuvvet denemesine karşı).

Sınırlar: yönetici yetkisiyle çalışan bir program Gözcü'yü yine sonlandırabilir. Özet dosyası yalnızca
yöneticilerin erişebildiği bir klasörde tutulursa (protect=True) standart yetkili programlar onu ne okuyabilir
ne silebilir; aksi hâlde aynı kullanıcıyla çalışan bir program dosyayı silerek PIN'i kaldırabilir.
"""
import hashlib
import hmac
import json
import os
import secrets
import subprocess
import threading
import time

ITERATIONS = 200_000
MIN_LEN, MAX_LEN = 4, 64
FREE_TRIES = 5                    # bu kadar yanlış denemeden sonra bekleme başlar
LOCK_BASE, LOCK_MAX = 30, 900     # sn: 30, 60, 120 ... en çok 15 dk
IDLE_DEFAULT, IDLE_MIN, IDLE_MAX = 15, 1, 720
MAX_SESSIONS = 20
CREATE_NO_WINDOW = 0x08000000


def _hash(pin, salt, iterations):
    return hashlib.pbkdf2_hmac("sha256", str(pin).encode("utf-8"), salt, iterations).hex()


def check_format(pin):
    """Geçerliyse '', değilse neden geçersiz olduğu."""
    pin = str(pin or "")
    if len(pin) < MIN_LEN:
        return f"PIN en az {MIN_LEN} karakter olmalı"
    if len(pin) > MAX_LEN:
        return f"PIN en çok {MAX_LEN} karakter olabilir"
    if len(set(pin)) == 1:
        return "PIN tek bir karakterin tekrarı olamaz"
    return ""


class PinAuth:
    def __init__(self, path, protect=False, clock=time.time):
        self.path, self.protect, self.clock = path, protect, clock
        self.lock = threading.Lock()
        self.cfg = None               # {"salt", "hash", "iter", "idle_min"} ya da None (PIN kapalı)
        self.sessions = {}            # oturum kimliği -> son etkinlik zamanı
        self.fails = 0
        self.locked_until = 0.0
        self.load_error = ""
        self._load()

    # ---- saklama
    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                d = json.load(f)
            bytes.fromhex(d["salt"])
            if not (isinstance(d.get("hash"), str) and len(d["hash"]) == 64):
                raise ValueError("özet biçimi")
            self.cfg = {"salt": d["salt"], "hash": d["hash"], "iter": int(d.get("iter") or ITERATIONS),
                        "idle_min": self._idle(d.get("idle_min"))}
        except FileNotFoundError:
            self.cfg = None
        except (OSError, ValueError, KeyError, TypeError) as e:
            # Dosya var ama okunamıyor: PIN'i sessizce kapatmak yerine paneli kilitli tut (güvenli taraf).
            self.cfg = {"salt": "", "hash": "", "iter": ITERATIONS, "idle_min": IDLE_DEFAULT}
            self.load_error = f"PIN dosyası okunamadı: {e}"

    @staticmethod
    def _idle(v):
        try:
            return max(IDLE_MIN, min(IDLE_MAX, int(float(v))))
        except (TypeError, ValueError):
            return IDLE_DEFAULT

    def _secure_dir(self, folder):
        """Klasöre yalnızca Yöneticiler ve SYSTEM erişsin (standart yetkili süreçler özeti okuyup silemesin)."""
        try:
            subprocess.run(["icacls", folder, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
                            "/grant:r", "*S-1-5-18:(OI)(CI)F"], capture_output=True, timeout=30,
                           creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
        except (OSError, subprocess.SubprocessError):
            pass

    def _save(self):
        folder = os.path.dirname(self.path)
        if self.cfg is None:
            try:
                os.remove(self.path)
            except FileNotFoundError:
                pass
            return
        new_dir = not os.path.isdir(folder)
        os.makedirs(folder, exist_ok=True)
        if self.protect and new_dir:
            self._secure_dir(folder)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f)
        os.replace(tmp, self.path)

    # ---- durum
    @property
    def enabled(self):
        return self.cfg is not None

    def idle_secs(self):
        return (self.cfg or {}).get("idle_min", IDLE_DEFAULT) * 60

    def wait_secs(self):
        return max(0, int(self.locked_until - self.clock() + 0.999))

    def status(self, sid=None):
        return {"enabled": self.enabled, "authed": self.check(sid), "wait": self.wait_secs(),
                "idle_min": (self.cfg or {}).get("idle_min", IDLE_DEFAULT), "protected": self.protect,
                "min_len": MIN_LEN, "error": self.load_error}

    # ---- PIN denetimi
    def _verify(self, pin):
        """Kilit altında çağrılır. -> (doğru mu, hata iletisi)"""
        wait = self.wait_secs()
        if wait:
            return False, f"Çok fazla yanlış deneme. {wait} saniye sonra yeniden deneyin."
        c = self.cfg
        ok = False
        if c and c["salt"]:
            ok = hmac.compare_digest(_hash(pin, bytes.fromhex(c["salt"]), c["iter"]), c["hash"])
        if ok:
            self.fails = 0
            return True, ""
        self.fails += 1
        if self.fails >= FREE_TRIES:
            self.locked_until = self.clock() + min(LOCK_MAX, LOCK_BASE * 2 ** (self.fails - FREE_TRIES))
            return False, f"Yanlış PIN. Çok fazla deneme: {self.wait_secs()} saniye beklemeniz gerekiyor."
        return False, f"Yanlış PIN ({FREE_TRIES - self.fails} deneme hakkı kaldı)."

    def login(self, pin):
        """-> (oturum kimliği ya da None, hata)"""
        with self.lock:
            if not self.enabled:
                return None, "PIN kapalı"
            ok, err = self._verify(pin)
            if not ok:
                return None, err
            self._prune()
            if len(self.sessions) >= MAX_SESSIONS:
                del self.sessions[min(self.sessions, key=self.sessions.get)]
            sid = secrets.token_urlsafe(32)
            self.sessions[sid] = self.clock()
            return sid, ""

    def _prune(self):
        lo = self.clock() - self.idle_secs()
        for s in [s for s, t in self.sessions.items() if t < lo]:
            del self.sessions[s]

    def check(self, sid):
        """Oturum geçerli mi? PIN kapalıysa herkes geçer. Süreyi uzatmaz (bkz. touch)."""
        if not self.enabled:
            return True
        if not sid:
            return False
        with self.lock:
            t = self.sessions.get(sid)
            if t is None:
                return False
            if self.clock() - t > self.idle_secs():
                del self.sessions[sid]
                return False
            return True

    def touch(self, sid):
        """Kullanıcı etkinliği: oturumun boşta kalma süresini sıfırlar."""
        if not self.check(sid):
            return False
        with self.lock:
            if sid in self.sessions:
                self.sessions[sid] = self.clock()
        return True

    def logout(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)

    # ---- PIN'i ayarlama
    def set_pin(self, new, current="", idle_min=None, sid=None, remove=False):
        """PIN'i kurar / değiştirir; `remove` ise kaldırır; `new` boşsa yalnızca boşta kalma süresini günceller.
        PIN zaten varsa `current` doğru olmalıdır.
        -> (ok, hata, yeni oturum kimliği ya da None)"""
        with self.lock:
            if self.enabled:
                ok, err = self._verify(current)
                if not ok:
                    return False, err.replace("Yanlış PIN", "Geçerli PIN yanlış"), None
            new = "" if remove else str(new or "")
            if not new and not remove:
                if not self.enabled:
                    return False, "Yeni PIN yazın", None
                self.cfg["idle_min"] = self._idle(idle_min)          # yalnızca süre değişiyor
                try:
                    self._save()
                except OSError as e:
                    return False, f"PIN ayarı kaydedilemedi: {e}", None
                return True, "", sid
            if new:
                err = check_format(new)
                if err:
                    return False, err, None
                salt = secrets.token_bytes(16)
                cfg = {"salt": salt.hex(), "hash": _hash(new, salt, ITERATIONS), "iter": ITERATIONS,
                       "idle_min": self._idle(idle_min if idle_min is not None else (self.cfg or {}).get("idle_min"))}
            else:
                cfg = None
            old, self.cfg = self.cfg, cfg
            try:
                self._save()
            except OSError as e:
                self.cfg = old
                return False, f"PIN ayarı kaydedilemedi: {e}", None
            self.load_error = ""
            self.sessions.clear()                # eski PIN'le açılmış tüm oturumlar düşer
            self.fails, self.locked_until = 0, 0.0
            if cfg is None:
                return True, "", None
            sid = secrets.token_urlsafe(32)      # PIN'i koyan tarayıcı açık kalır
            self.sessions[sid] = self.clock()
            return True, "", sid

    def reset(self):
        """PIN'i siler (komut satırından --reset-pin; dosyayı silebilecek yetki gerekir)."""
        with self.lock:
            try:
                os.remove(self.path)
            except FileNotFoundError:
                pass
            self.cfg, self.load_error = None, ""
            self.sessions.clear()


LOCK_HTML = """<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gözcü — kilitli</title><link rel="icon" href="/favicon.ico">
<style>
:root{color-scheme:dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0f16;color:#e6edf3;font:14px "Segoe UI",system-ui,sans-serif}
.box{width:min(340px,88vw);background:#121824;border:1px solid #263041;border-radius:14px;padding:26px 24px;box-shadow:0 30px 80px rgba(0,0,0,.5)}
h1{font-size:18px;margin:0 0 4px}p{margin:0 0 16px;color:#8b98a9;font-size:13px;line-height:1.5}
input{width:100%;box-sizing:border-box;font:inherit;font-size:16px;letter-spacing:2px;color:#e6edf3;background:#0d121b;border:1px solid #33405a;border-radius:8px;padding:10px 12px;outline:none}
input:focus{border-color:#4cc2ff}
button{width:100%;margin-top:12px;font:inherit;font-weight:600;color:#06131d;background:#4cc2ff;border:0;border-radius:8px;padding:10px;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
#msg{min-height:20px;margin-top:12px;color:#f85149;font-size:13px}
</style></head><body>
<form class="box" id="f" autocomplete="off">
  <h1>Gözcü kilitli</h1><p>Paneli açmak için PIN'i girin.</p>
  <input id="pin" type="password" autocomplete="off" autofocus aria-label="PIN" maxlength="64">
  <button id="go" type="submit">Kilidi aç</button><div id="msg" role="alert"></div>
</form>
<script>
const f=document.getElementById("f"),pin=document.getElementById("pin"),go=document.getElementById("go"),msg=document.getElementById("msg");
let wait=__WAIT__,timer=null;
function tick(){ if(wait>0){ go.disabled=true; msg.textContent="Çok fazla yanlış deneme. "+wait+" saniye sonra yeniden deneyin."; wait--; timer=setTimeout(tick,1000); } else { go.disabled=false; if(timer){ msg.textContent=""; timer=null; } } }
tick();
f.addEventListener("submit",async e=>{ e.preventDefault(); if(go.disabled||!pin.value) return; go.disabled=true;
  try{ const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json","X-Gozcu":"1"},body:JSON.stringify({pin:pin.value})}); const d=await r.json();
    if(d.ok){ location.reload(); return; } pin.value=""; pin.focus(); wait=d.wait||0; if(wait>0) tick(); else { msg.textContent=d.error||"Yanlış PIN"; go.disabled=false; } }
  catch(err){ msg.textContent="Gözcü'ye ulaşılamıyor"; go.disabled=false; } });
</script></body></html>
"""
