"""
Gözcü - hosts dosyası: okuma, şüpheli kayıtları işaretleme, alan adı engelleme.

Kapsam bilerek dardır (genel bir düzenleyici değildir):
  - alan adı engelle / engeli kaldır: yalnızca Gözcü'nün eklediği, "# Gozcu" ile etiketli satırlar eklenir ve silinir;
  - başkasının eklediği bir satır silinmez, yalnızca devre dışı bırakılır (yorum satırı yapılır) ve geri alınabilir;
  - dosyanın geri kalanı, kodlaması ve satır sonları olduğu gibi korunur.

Sınır: hosts engeli güvenli DNS (DoH) kullanan tarayıcılarda ve adresi doğrudan kullanan programlarda etkisizdir.
"""
import ipaddress
import os
import re

import syspath

PATH = os.path.join(syspath.SYS32, "drivers", "etc", "hosts")      # sistem klasörü Windows'tan sorulur
TAG = "# Gozcu"                      # Gözcü'nün eklediği engel satırlarının sonundaki etiket
OFF = "#gozcu-kapali# "              # Gözcü'nün devre dışı bıraktığı (yorum yapılmış) satırın öneki
BLOCK_IPS = ("0.0.0.0", "::")        # IPv4 ve IPv6 yanıtı; ikisi de olmazsa tarayıcı öbür aileden bağlanır
MAX_BYTES = 4 * 1024 * 1024

# Yaygın, zararsız kayıtlar (Docker / WSL / localhost)
BENIGN = ("localhost", "docker.internal", "wsl.localhost", "broadcasthost")
# Engellenmesi Windows'u bozan ya da Defender'ın "hosts dosyası ele geçirildi" saydığı alan adları
REFUSE_SUFFIXES = ("microsoft.com", "windowsupdate.com", "windows.com", "msftconnecttest.com", "msftncsi.com")
# Zararlı yazılımların hosts ile kestiği güvenlik / güncelleme siteleri
SECURITY_WORDS = ("microsoft", "windowsupdate", "defender", "kaspersky", "eset", "avast", "avg.com", "bitdefender",
                  "malwarebytes", "norton", "symantec", "mcafee", "sophos", "trendmicro", "virustotal", "avira")

_CGNAT = ipaddress.ip_network("100.64.0.0/10")      # Tailscale / CGNAT: internete yönlendirilmez
_LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
_DOMAIN_RE = re.compile(rf"^{_LABEL}(\.{_LABEL})+$")


def normalize_domain(value):
    """Kullanıcının yazdığı metinden alan adı çıkarır (adres, port, yol ve sondaki nokta atılır). Geçersizse ''."""
    d = str(value or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0]
    if d.count(":") == 1:
        d = d.split(":")[0]
    d = d.strip().rstrip(".")
    try:
        d = d.encode("idna").decode("ascii")          # Türkçe karakterli alan adları (punycode)
    except (UnicodeError, ValueError):
        return ""
    if len(d) > 253 or not _DOMAIN_RE.match(d):
        return ""
    try:
        ipaddress.ip_address(d)
        return ""                                      # IP adresi alan adı değildir (onu güvenlik duvarı engeller)
    except ValueError:
        return d


def refuse_reason(domain):
    """Bu alan adının engellenmesine neden izin verilmediği; engellenebiliyorsa ''."""
    for s in REFUSE_SUFFIXES:
        if domain == s or domain.endswith("." + s):
            return (f"{s} alan adları hosts ile engellenmez: Windows güncellemelerini ve ağ denetimini bozar, "
                    f"Windows Defender da bunu tehdit (hosts dosyası ele geçirildi) sayar.")
    if domain == "localhost" or domain.endswith(".localhost"):
        return "localhost engellenemez."
    return ""


def decode(raw):
    """-> (metin, kodlama, satır sonu). Dosya geri yazılırken aynı kodlama ve satır sonu kullanılır."""
    if raw.startswith(b"\xef\xbb\xbf"):
        text, enc = raw[3:].decode("utf-8", "replace"), "utf-8-sig"
    else:
        try:
            text, enc = raw.decode("utf-8"), "utf-8"
        except UnicodeDecodeError:
            text, enc = raw.decode("mbcs" if os.name == "nt" else "latin-1", "replace"), "mbcs" if os.name == "nt" else "latin-1"
    nl = "\r\n" if "\r\n" in text or "\n" not in text else "\n"
    return text, enc, nl


def parse(text):
    """Satırları çözer. Her kayıt: {"n": satır no, "ip", "names": [...], "gozcu": bool, "off": bool, "raw"}.
    Yalnızca adres satırları (ve Gözcü'nün devre dışı bıraktıkları) döner; öbür yorumlar atlanır."""
    out = []
    for n, line in enumerate(text.splitlines(), start=1):
        raw = line.rstrip()
        s = raw.strip()
        off = s.startswith(OFF.strip())
        if off:
            s = s[len(OFF.strip()):].strip()
        elif s.startswith("#") or not s:
            continue
        body, _, comment = s.partition("#")
        parts = body.split()
        if len(parts) < 2:
            continue
        try:
            ip = str(ipaddress.ip_address(parts[0].split("%")[0]))
        except ValueError:
            continue
        out.append({"n": n, "ip": ip, "names": [p.lower() for p in parts[1:]], "off": off, "raw": raw,
                    "gozcu": comment.strip().lower().startswith(TAG[1:].strip().lower())})
    return out


def classify(entry):
    """-> (düzey, açıklama): 'ok' zararsız, 'block' adı engelliyor, 'warn' yönlendiriyor, 'bad' güvenlik sitesini kesiyor."""
    if entry["off"]:
        return "off", "Gözcü tarafından devre dışı bırakıldı"
    if entry["gozcu"]:
        return "block", "Gözcü engeli"
    names = entry["names"]
    if all(any(n == b or n.endswith("." + b) for b in BENIGN) for n in names):
        return "ok", "Bilinen kayıt (localhost / Docker / WSL)"
    a = ipaddress.ip_address(entry["ip"])
    sink = a.is_loopback or a.is_unspecified
    if any(w in n for n in names for w in SECURITY_WORDS):
        return "bad", ("Bir güvenlik / güncelleme sitesine erişimi kesiyor" if sink
                       else "Bir güvenlik / güncelleme sitesini başka adrese yönlendiriyor")
    if sink:
        return "block", "Bu adı engelliyor (reklam / izleme engelleme listesi olabilir)"
    if a.is_private or a.is_link_local or (a.version == 4 and a in _CGNAT):
        return "ok", "Yerel ağdaki ya da Tailscale / CGNAT aralığındaki bir adrese yönlendirme"
    return "warn", "Adı internetteki başka bir adrese yönlendiriyor; siz eklemediyseniz sahte siteye götürebilir"


def blocked_domains(entries):
    """Gözcü'nün engellediği alan adları (sıralı, tekil)."""
    return sorted({n for e in entries if e["gozcu"] and not e["off"] for n in e["names"]})


def foreign_keys(entries):
    """Gözcü'ye ait olmayan etkin kayıtların kümesi: değişiklik izleme bununla karşılaştırır."""
    return {f'{e["ip"]} {n}' for e in entries if not e["gozcu"] and not e["off"] for n in e["names"]}


def _join(lines, nl, trailing=True):
    return nl.join(lines) + (nl if trailing and lines else "")


def add_block(text, domain, nl="\r\n"):
    """Alan adı için engel satırlarını ekler. Zaten engelliyse metni değiştirmeden döndürür."""
    if domain in blocked_domains(parse(text)):
        return text
    lines = text.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    lines += [f"{ip} {domain} {TAG}" for ip in BLOCK_IPS]
    return _join(lines, nl)


def remove_block(text, domain, nl="\r\n"):
    """Yalnızca Gözcü'nün bu alan adı için eklediği satırları siler."""
    drop = {e["n"] for e in parse(text) if e["gozcu"] and e["names"] == [domain]}
    lines = [l for n, l in enumerate(text.splitlines(), start=1) if n not in drop]
    return _join(lines, nl)


def set_line_off(text, raw, off, nl="\r\n"):
    """Başkasının eklediği satırı devre dışı bırakır (yorum yapar) ya da geri açar. Satır bulunamazsa None."""
    target = raw.rstrip()
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if l.rstrip() != target:
            continue
        s = l.strip()
        if off and not s.startswith("#"):
            lines[i] = OFF + s
        elif not off and s.startswith(OFF.strip()):
            lines[i] = s[len(OFF.strip()):].strip()
        else:
            return None
        return _join(lines, nl)
    return None


def read(path=PATH):
    """-> (metin, kodlama, satır sonu). Dosya yoksa boş metin."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return "", "utf-8", "\r\n"
    if len(raw) > MAX_BYTES:
        raise OSError("hosts dosyası beklenenden çok büyük")
    return decode(raw)


def write(text, enc, path=PATH):
    data = text.encode("utf-8" if enc == "utf-8-sig" else enc, "replace")
    if enc == "utf-8-sig":
        data = b"\xef\xbb\xbf" + data
    with open(path, "wb") as f:           # yerinde yaz: dosyanın izinleri (ACL) korunur
        f.write(data)
