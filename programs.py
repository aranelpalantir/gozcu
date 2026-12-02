"""
Gözcü - yüklü programlar (Ayarlar > Uygulamalar listesinin kaynağı: kayıt defterindeki Uninstall anahtarları).

Kaldırma, programın kendi kaldırıcısını çalıştırır (Windows'un yaptığı gibi); Gözcü kalıntı temizlemez. Komut, istemciden
gelen metinden değil, kayıt defterinden o an yeniden okunan kayıttan alınır.
"""
import os
import re
import subprocess
import time
import winreg

ROOTS = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "Tüm kullanıcılar", "HKLM"),
         (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "Tüm kullanıcılar (32-bit)", "HKLM32"),
         (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall", "Bu kullanıcı", "HKCU")]
GUID_RE = re.compile(r"^\{[0-9A-Fa-f\-]{36}\}$")
RECENT_DAYS = 7


def _val(k, name, default=""):
    try:
        return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return default


def install_time(date_str, key_written):
    """InstallDate (YYYYMMDD) varsa o; yoksa kayıt anahtarının son yazılma zamanı. -> unix zamanı ya da 0"""
    s = str(date_str or "").strip()
    if re.fullmatch(r"\d{8}", s):
        try:
            return time.mktime(time.strptime(s, "%Y%m%d"))
        except (ValueError, OverflowError):
            pass
    if key_written:
        return key_written / 1e7 - 11644473600          # FILETIME (100 ns, 1601) -> unix
    return 0


def entry_from(values, key_written, sub, scope, tag):
    """Kayıt defteri değerlerinden program kaydı; listelenmemesi gerekenler için None."""
    name = str(values.get("DisplayName") or "").strip()
    if not name or values.get("SystemComponent") == 1 or values.get("ParentKeyName") \
            or str(values.get("ReleaseType") or "") in ("Update", "Hotfix", "Security Update"):
        return None
    unins = str(values.get("UninstallString") or "").strip()
    msi = values.get("WindowsInstaller") == 1 and bool(GUID_RE.match(sub))
    size = values.get("EstimatedSize")
    return {"id": f"{tag}|{sub}", "name": name[:200], "version": str(values.get("DisplayVersion") or "")[:60],
            "publisher": str(values.get("Publisher") or "").strip()[:120], "scope": scope,
            "installed": install_time(values.get("InstallDate"), key_written),
            "size": int(size) * 1024 if isinstance(size, int) and size > 0 else 0,
            "location": str(values.get("InstallLocation") or "").strip().strip('"')[:300],
            "can_uninstall": bool(unins) or msi, "msi": msi}


def installed():
    out, seen = [], set()
    for hive, path, scope, tag in ROOTS:
        try:
            root = winreg.OpenKey(hive, path)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(root, sub) as k:
                        vals = {n: _val(k, n, None) for n in ("DisplayName", "DisplayVersion", "Publisher", "InstallDate",
                                                               "InstallLocation", "UninstallString", "WindowsInstaller",
                                                               "SystemComponent", "ParentKeyName", "ReleaseType", "EstimatedSize")}
                        written = winreg.QueryInfoKey(k)[2]
                except OSError:
                    continue
                e = entry_from(vals, written, sub, scope, tag)
                if e and (e["name"].lower(), e["version"]) not in seen:
                    seen.add((e["name"].lower(), e["version"]))
                    out.append(e)
    return sorted(out, key=lambda e: e["name"].lower())


def _find_key(entry_id):
    tag, _, sub = str(entry_id).partition("|")
    for hive, path, scope, t in ROOTS:
        if t == tag and sub and "\\" not in sub:
            return hive, path + "\\" + sub, sub
    return None


def uninstall_command(entry_id):
    """Kayıt defterinden o an okunan kaldırma komutu. -> (komut, hata)"""
    loc = _find_key(entry_id)
    if not loc:
        return "", "Program bulunamadı"
    hive, path, sub = loc
    try:
        with winreg.OpenKey(hive, path) as k:
            name = _val(k, "DisplayName")
            unins = str(_val(k, "UninstallString") or "").strip()
            msi = _val(k, "WindowsInstaller", 0) == 1 and bool(GUID_RE.match(sub))
    except OSError:
        return "", "Program bulunamadı (kaldırılmış olabilir)"
    if msi:          # Windows Installer: /I (onar/değiştir) yerine /X (kaldır)
        msiexec = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "msiexec.exe")
        return f'"{msiexec}" /X{sub}', ""
    if not unins:
        return "", f"{name} kendi kaldırma komutunu bildirmiyor"
    return unins, ""


def run_uninstall(cmd, popen=subprocess.Popen):
    """Kaldırıcıyı başlatır (beklemez; kaldırıcının kendi penceresi açılır)."""
    popen(cmd, close_fds=True)


def recent(entries, now=None, days=RECENT_DAYS):
    now = now or time.time()
    return [e for e in entries if e["installed"] and now - e["installed"] <= days * 86400]
