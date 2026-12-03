"""
Gözcü - güncel olmayan programlar (Windows'un kendi paket yöneticisi winget).

winget internete çıkar; bu yüzden yalnızca kullanıcı “Güncellemeleri denetle” ya da “Güncelle”ye basınca çalıştırılır.

Güvenlik: winget kullanıcı başına kurulur ve çalıştırılan dosya (%LOCALAPPDATA%\\Microsoft\\WindowsApps\\winget.exe) kullanıcının
yazabildiği bir yoldadır. Gözcü yönetici olarak çalışırken böyle bir dosyayı yükseltilmiş çalıştırmak, standart yetkili
herhangi bir programın o dosyayı değiştirip yönetici yetkisi kazanması demektir. Bu yüzden:
  * yönetici değilken kullanıcının kendi winget'i kullanılır (yetki yükselmesi yoktur);
  * yöneticiyken yalnızca yazılabilir olmayan bir yoldaki winget (Program Files\\WindowsApps altındaki paket) kullanılır;
    böyle bir dosya bulunamazsa hiçbir şey çalıştırılmaz, kullanıcıya komut gösterilir.
Paket kimliği kullanıcıdan değil, winget'in kendi çıktısından alınır, biçimi doğrulanır ve komut satırına liste olarak geçer.
"""
import glob
import os
import re

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{1,127}$")
_DASHES = re.compile(r"^-{5,}\s*$")


def parse_upgrade(text):
    """`winget upgrade` çıktısını ayrıştırır -> [{"name","id","version","available","source"}].
    Sütun başlangıçları başlık satırındaki sözcüklerden alınır (başlıklar dile göre değişir ama sütun sayısı aynıdır)."""
    # ilerleme göstergesi \r ile aynı satırın üstüne yazar: yalnızca her satırın son parçası kalır
    lines = [ln.split("\r")[-1].rstrip() for ln in str(text or "").replace("\r\n", "\n").split("\n")]
    rows, i = [], 0
    while i < len(lines):
        if not (_DASHES.match(lines[i]) and i > 0 and lines[i - 1].strip()):
            i += 1
            continue
        starts = [m.start() for m in re.finditer(r"\S+", lines[i - 1])]
        i += 1
        if len(starts) not in (4, 5):
            continue
        while i < len(lines) and lines[i].strip():
            ln = lines[i]
            i += 1
            cols = [ln[a:b].strip() for a, b in zip(starts, starts[1:] + [None])]
            if len(cols) < 4 or not ID_RE.match(cols[1]):
                continue          # altbilgi satırı ("3 upgrades available.") ya da bozuk satır
            rows.append({"name": cols[0][:120], "id": cols[1], "version": cols[2][:40], "available": cols[3][:40],
                         "source": cols[4][:20] if len(cols) > 4 else ""})
    return rows


def find(admin, env=None, glob_fn=glob.glob, exists=os.path.isfile, writable=lambda p: None):
    """winget.exe'nin tam yolu. -> (yol, neden): yol None ise neden "yok" (kurulu değil) ya da "güvensiz"
    (yönetici olarak çalışırken yalnızca kullanıcının yazabildiği bir yolda bulundu)."""
    env = os.environ if env is None else env
    protected = []
    pf = env.get("ProgramFiles")
    if pf:
        protected = sorted(glob_fn(os.path.join(pf, "WindowsApps", "Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe", "winget.exe")),
                           reverse=True)
    la = env.get("LOCALAPPDATA")
    alias = os.path.join(la, "Microsoft", "WindowsApps", "winget.exe") if la else None
    if not admin:
        for p in ([alias] if alias else []) + protected:
            if exists(p):
                return p, ""
        return None, "yok"
    for p in protected:      # yönetici: yalnızca standart kullanıcıların yazamadığı yol
        if exists(p) and writable(p) is False and writable(os.path.dirname(p)) is False:
            return p, ""
    if alias and exists(alias):
        return None, "güvensiz"
    return None, "yok"


def check_args():
    return ["upgrade", "--accept-source-agreements", "--disable-interactivity"]


def upgrade_args(pkg_id):
    if not ID_RE.match(str(pkg_id or "")):
        raise ValueError("Geçersiz paket kimliği")
    return ["upgrade", "--id", pkg_id, "--exact", "--accept-source-agreements", "--accept-package-agreements",
            "--disable-interactivity"]


def manual_command(pkg_id=None):
    """Kullanıcının kendi (yükseltilmemiş) terminalinde çalıştırabileceği komut."""
    if pkg_id is None:
        return "winget upgrade"
    if not ID_RE.match(str(pkg_id)):
        raise ValueError("Geçersiz paket kimliği")
    return f"winget upgrade --id {pkg_id} --exact"
