"""
Gözcü - güvenli klasöre kurulum (`Gozcu.exe --install` ve panelden "Güvenli klasöre taşı"): saf mantık.

Gözcü yönetici olarak çalışırken exe'si standart yetkili programların yazabildiği bir yerdeyse (İndirilenler, masaüstü...), o
programlar exe'yi değiştirip bir sonraki başlatmada yönetici yetkisi kazanabilir. Çözüm exe'yi yalnızca yöneticilerin yazabildiği
%ProgramFiles%\\Gozcu\\ klasörüne kopyalamaktır. Bu modül yalnızca kopyalama + izin adımlarını ve karar mantığını taşır;
zamanlanmış görev, süreç durdurma ve yeniden başlatma sysdash.py'dedir. Komut çalıştırıcı (icacls) dışarıdan verilir, böylece
testler gerçek izin değiştirmeden çalışır.

Güvenlik ilkeleri: önce klasörün izinleri sıkılaştırılır, SONRA exe kopyalanır (exe hiçbir an zayıf izinli klasörde durmaz);
izinler uygulanamazsa ya da sonradan hâlâ zayıf görünürse kurulum durur; kopya SHA-256 ile doğrulanır; eski dosya SİLİNMEZ.
"""
import hashlib
import ntpath
import os
import shutil

import updater

APP_NAME = "Gozcu"
EXE_NAME = "Gozcu.exe"
ADMINS, SYSTEM, USERS = "*S-1-5-32-544", "*S-1-5-18", "*S-1-5-32-545"


def target_dir(env=None):
    """%ProgramFiles%\\Gozcu (64 bit Gözcü için 64 bit Program Files)."""
    env = os.environ if env is None else env
    base = env.get("ProgramW6432") or env.get("ProgramFiles") or r"C:\Program Files"
    return ntpath.join(base, APP_NAME)


def acl_steps():
    """icacls argümanları (klasör adından sonra): sahip Yöneticiler; Yöneticiler ve SYSTEM tam yetki; Users yalnızca
    okuma + çalıştırma (standart kullanıcı Gözcü'yü yine açabilsin, ama değiştiremesin). Miras kapatılır."""
    return [["/setowner", ADMINS, "/T", "/C"],
            ["/inheritance:r", "/grant:r", f"{ADMINS}:(OI)(CI)F", "/grant:r", f"{SYSTEM}:(OI)(CI)F",
             "/grant:r", f"{USERS}:(OI)(CI)RX"]]


def _same(a, b):
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pick_instances(procs, src, dst, self_pid):
    """Durdurulacak eski Gözcü süreçleri: exe yolu kaynak ya da hedef Gozcu.exe olanlar (kendimiz hariç).
    procs: (pid, exe_yolu) çiftleri. Başka bir programa dokunulmaz."""
    ours = {os.path.normcase(os.path.abspath(p)) for p in (src, dst) if p}
    out = []
    for pid, exe in procs:
        if pid == self_pid or not exe:
            continue
        if os.path.normcase(os.path.abspath(exe)) in ours:
            out.append(pid)
    return out


def install(src, dst_dir, run, weak=None, icacls="icacls.exe"):
    """src exe'sini dst_dir\\Gozcu.exe olarak kurar. run(argv) -> çıkış kodu. weak(yol) -> True/False/None: kurulumdan sonra
    yol hâlâ yönetici olmayanlarca yazılabiliyor mu (None: bilinmiyor).
    -> {"ok", "dst", "src", "error", "steps"}. Eski (src) dosya silinmez."""
    steps = []
    res = {"ok": False, "dst": ntpath.join(dst_dir, EXE_NAME), "src": src, "error": "", "steps": steps}
    dst = os.path.join(dst_dir, EXE_NAME)
    res["dst"] = dst
    if not os.path.isfile(src) or not src.lower().endswith(".exe"):
        res["error"] = "Kaynak Gozcu.exe bulunamadı"
        return res
    if _same(src, dst):
        res["error"] = "Gözcü zaten bu klasörde kurulu"
        return res
    try:
        os.makedirs(dst_dir, exist_ok=True)
        steps.append("klasör hazır")
    except OSError as e:
        res["error"] = f"Klasör oluşturulamadı: {e}"
        return res
    for args in acl_steps():          # önce izinler, sonra dosya
        try:
            code = run([icacls, dst_dir] + args)
        except OSError as e:
            res["error"] = f"İzinler ayarlanamadı: {e}"
            return res
        if code != 0:
            res["error"] = "Klasör izinleri ayarlanamadı (icacls hata kodu %s); exe kopyalanmadı" % code
            return res
    steps.append("izinler: yalnızca Yöneticiler yazabilir, Kullanıcılar okuyup çalıştırabilir")
    new = dst + ".new"
    try:
        shutil.copyfile(src, new)
        if sha256(new) != sha256(src):
            raise OSError("kopya doğrulanamadı (SHA-256 uyuşmuyor)")
        if os.path.exists(dst):
            updater.swap_exe(dst, new)       # eski kurulum çalışıyor olabilir: yeniden adlandırarak değiştirilir
        else:
            os.replace(new, dst)
        steps.append("exe kopyalandı ve doğrulandı")
    except OSError as e:
        try:
            os.remove(new)
        except OSError:
            pass
        res["error"] = f"Kopyalanamadı: {e}"
        return res
    if weak is not None:
        for p in (dst_dir, dst):
            if weak(p):
                res["error"] = f"{p} kurulumdan sonra hâlâ yönetici olmayanlarca yazılabiliyor; Gözcü orada çalıştırılmamalı"
                return res
        steps.append("izinler doğrulandı")
    res["ok"] = True
    return res


def done_text(res):
    """Kullanıcıya gösterilecek kısa sonuç (eski dosyanın yeri dahil)."""
    if not res.get("ok"):
        return "Kurulum yapılamadı: " + (res.get("error") or "bilinmeyen hata")
    return (f"Gözcü {res['dst']} konumuna kuruldu. Eski dosya silinmedi: {res['src']} — dilerseniz kendiniz silebilirsiniz.")
