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
import re
import secrets
import subprocess
import threading
import time

import syspath

ITERATIONS = 200_000
ADMIN_SIDS = {"BA", "SY", "S-1-5-32-544", "S-1-5-18"}          # Yöneticiler, SYSTEM
FOLDER_DACL = "D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)"           # yalnızca Yöneticiler ve SYSTEM, alt öğelere de geçer
FILE_DACL = "D:PAI(A;;FA;;;BA)(A;;FA;;;SY)"
INSECURE_DIR = ("PIN klasörü yalnızca yöneticilere açık hâle getirilemedi; başka bir hesap PIN dosyasını değiştirebilir "
                "ya da silebilir. Güvenlik için panel kilitli tutuluyor. Klasörü yönetici olarak silip "
                "Gozcu.exe --reset-pin çalıştırın, sonra PIN'i yeniden koyun.")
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
    """
    path      : PIN özetinin durduğu dosya
    protect   : klasör yalnızca yöneticilere açık tutulur (yönetici olarak çalışan Gözcü)
    fallback  : öbür yetki düzeyinin kullandığı konum. Yönetici modunda oradaki PIN korumalı konuma taşınır; standart
                modda korumalı konumda okunamayan bir PIN varsa panel kilitli kalır. Böylece "yönetici olarak yeniden
                başlat" ya da tersi PIN'i sessizce devre dışı bırakmaz.
    """
    LOCKED = {"salt": "", "hash": "", "iter": ITERATIONS, "idle_min": IDLE_DEFAULT}     # açılamayan PIN: kilitli kal

    def __init__(self, path, protect=False, clock=time.time, fallback=None):
        self.path, self.protect, self.clock, self.fallback = path, protect, clock, fallback
        self.lock = threading.Lock()
        self.cfg = None               # {"salt", "hash", "iter", "idle_min"} ya da None (PIN kapalı)
        self.source = None            # PIN'in okunduğu dosya
        self.sessions = {}            # oturum kimliği -> son etkinlik zamanı
        self.fails = 0
        self.locked_until = 0.0
        self.load_error = ""
        self._gone_t = 0.0
        self.secured = False          # korumalı klasörün yalnızca yöneticilere açık olduğu doğrulandı mı
        self._load()

    # ---- saklama
    @staticmethod
    def _read(path):
        with open(path, "r", encoding="utf-8") as f:
            d = json.load(f)
        bytes.fromhex(d["salt"])
        if not (isinstance(d.get("hash"), str) and len(d["hash"]) == 64):
            raise ValueError("özet biçimi")
        return {"salt": d["salt"], "hash": d["hash"], "iter": int(d.get("iter") or ITERATIONS),
                "idle_min": PinAuth._idle(d.get("idle_min"))}

    def _load(self):
        self.cfg, self.source, self.load_error = None, None, ""
        for path in [self.path] + ([self.fallback] if self.fallback else []):
            try:
                self.cfg, self.source = self._read(path), path
                break
            except FileNotFoundError:
                continue
            except PermissionError:
                # Dosya var ama bu yetkiyle okunamıyor (PIN yönetici modunda kurulmuş): paneli açık bırakma.
                self.cfg, self.source = dict(self.LOCKED), path
                self.load_error = ("PIN yönetici modunda kurulmuş; bu yetki düzeyinde doğrulanamıyor. "
                                   "Gözcü'yü yönetici olarak çalıştırın.")
                break
            except (OSError, ValueError, KeyError, TypeError, OverflowError) as e:
                # Dosya var ama bozuk: PIN'i sessizce kapatmak yerine paneli kilitli tut (güvenli taraf).
                self.cfg, self.source = dict(self.LOCKED), path
                self.load_error = f"PIN dosyası okunamadı: {e}"
                break
        if self.cfg and self.cfg["salt"] and self.source == self.fallback and self.protect:
            try:      # standart modda kurulmuş PIN: korumalı konuma taşı
                self._save()
                os.remove(self.fallback)
                self.source = self.path
            except OSError:
                pass
        if self.protect and os.path.isdir(os.path.dirname(self.path)):
            self.secured = self._secure_dir(os.path.dirname(self.path))
            if not self.secured:
                # Klasör önceden başka bir hesap tarafından oluşturulup izin bırakılmış olabilir: oradaki PIN dosyasına
                # güvenme (değiştirilmiş ya da konmuş olabilir), paneli kilitli tut.
                self.cfg = dict(self.LOCKED) if self.cfg is not None else None
                self.load_error = INSECURE_DIR

    @staticmethod
    def _idle(v):
        try:
            return max(IDLE_MIN, min(IDLE_MAX, int(float(v))))
        except (TypeError, ValueError, OverflowError):
            return IDLE_DEFAULT

    @staticmethod
    def admin_only(sddl):
        """SDDL metnindeki sahip ve izinler yalnızca Yöneticiler / SYSTEM'e mi ait? İzin veren her girdi bunlardan
        birine ait olmalı; reddeden girdiler zararsızdır. DACL'siz (herkese açık) tanımlayıcı reddedilir."""
        m = re.fullmatch(r"O:([A-Z]{2}|S-[0-9-]+)(?:G:(?:[A-Z]{2}|S-[0-9-]+))?D:([A-Z]*)((?:\([^()]*\))*)", sddl or "")
        if not m or m.group(1) not in ADMIN_SIDS or "NO_ACCESS_CONTROL" in sddl:
            return False
        aces = re.findall(r"\(([^()]*)\)", m.group(3))
        if not aces:
            return False
        for ace in aces:
            f = ace.split(";")
            if len(f) < 6:
                return False
            if f[0] == "D":
                continue
            if f[0] != "A" or f[5] not in ADMIN_SIDS:
                return False
        return True

    def _secure_dir(self, folder):
        """Klasörün sahibi Yöneticiler olsun ve yalnızca Yöneticiler ile SYSTEM erişsin; sonuç geri okunarak doğrulanır.
        Her seferinde uygulanır: klasörü önceden standart yetkili bir program (başka bir hesap dahil) oluşturup kendine
        izin bırakmış olabilir. icacls /grant:r yalnızca adı verilen hesapların iznini değiştirir, başkasının izni kalır;
        bu yüzden izin listesi bütünüyle yeniden yazılır. -> doğrulandı mı"""
        icacls = os.path.join(syspath.SYS32, "icacls.exe")
        try:     # sahipliği almak için icacls gereken ayrıcalığı kendisi açar
            subprocess.run([icacls, folder, "/setowner", "*S-1-5-32-544", "/T", "/C"], capture_output=True, timeout=30,
                           cwd=syspath.SYS32, creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            syspath.set_dacl(folder, FOLDER_DACL)
            checked = [folder]
            for name in os.listdir(folder):
                p = os.path.join(folder, name)
                syspath.set_dacl(p, FILE_DACL if not os.path.isdir(p) else FOLDER_DACL)
                checked.append(p)
            return all(self.admin_only(syspath.read_sddl(p)) for p in checked)
        except OSError:
            return False

    def _save(self):
        folder = os.path.dirname(self.path)
        if self.cfg is None:
            for path in [self.path] + ([self.fallback] if self.fallback else []):
                try:
                    os.remove(path)
                except FileNotFoundError:
                    pass
                except OSError:
                    if path == self.path:
                        raise
            self.source = None
            return
        os.makedirs(folder, exist_ok=True)
        if self.protect:
            self.secured = self._secure_dir(folder)
            if not self.secured:
                raise OSError(INSECURE_DIR)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f)
        os.replace(tmp, self.path)
        self.source = self.path

    def _check_removed(self):
        """PIN dosyası silindiyse (yönetici `--reset-pin` çalıştırdı) çalışan Gözcü de PIN'i bırakır; yeniden başlatma
        gerekmez. Korumalı konumda dosyayı yalnızca yöneticiler silebilir; bu, klasörün yalnızca yöneticilere açık olduğu
        doğrulanmışsa geçerlidir. Doğrulanamamışsa silinme başka bir hesaptan gelmiş olabilir: PIN bırakılmaz.
        En çok 5 saniyede bir bakılır."""
        now = time.time()
        if self.cfg is None or not self.source or now - self._gone_t < 5:
            return
        if self.protect and self.source == self.path and not self.secured:
            return
        self._gone_t = now
        try:
            if os.path.exists(self.source) or not os.path.isdir(os.path.dirname(self.source)):
                return            # klasör de yoksa / erişilemiyorsa karar verme
        except OSError:
            return
        with self.lock:
            self.cfg, self.source, self.load_error = None, None, ""
            self.sessions.clear()
            self.fails, self.locked_until = 0, 0.0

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
        self._check_removed()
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
        """PIN'i siler (komut satırından --reset-pin). Silinemeyen bir PIN dosyası kalırsa OSError: yönetici gerekir."""
        with self.lock:
            failed = None
            for path in [self.path] + ([self.fallback] if self.fallback else []):
                try:
                    os.remove(path)
                except FileNotFoundError:
                    pass
                except OSError as e:
                    failed = e
            if failed:
                raise failed
            self.cfg, self.source, self.load_error = None, None, ""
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
