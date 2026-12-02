"""
Gözcü - güvenilir kök sertifika izleme.

Bilgisayarın güvendiği kök sertifikalara yeni bir tane eklenmesi, şifreli (HTTPS) trafiğin araya girilerek okunmasının
en net belirtisidir: bunu yapan program kendi kökünü yükler. Bu modül kök deposunun fiziksel kayıtlarını
(kayıt defteri) okur ve bir öncekiyle karşılaştırır.

Windows'un kendiliğinden indirdiği kökler (Microsoft kök programı) ayrı bir depoya (AuthRoot) gider ve izlenmez;
bu yüzden olağan web gezintisi uyarı üretmez.
"""
import winreg

import addrinfo

# (kovan, anahtar, etiket, düzey): kullanıcı deposuna eklenen kök en şüphelisidir (yönetici gerekmeden eklenebilir)
STORES = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\SystemCertificates\Root\Certificates", "Kullanıcı", "high"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates", "Bilgisayar", "warn"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\SystemCertificates\Root\Certificates", "Grup ilkesi", "warn"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\EnterpriseCertificates\Root\Certificates", "Kurum", "warn"),
    (winreg.HKEY_CURRENT_USER, r"Software\Policies\Microsoft\SystemCertificates\Root\Certificates", "Kullanıcı ilkesi", "warn"),
]
LEVEL = {label: lvl for _, _, label, lvl in STORES}
CERT_PROP = 0x20          # serileştirilmiş özellik listesindeki sertifika (DER)

# Trafiği bilerek açan bilinen ürünler: uyarıda açıklama olarak gösterilir
KNOWN = [("superfish", "Superfish — kullanıcıları gözetlediği bilinen reklam yazılımı"),
         ("edellroot", "eDellRoot — bilinen güvenlik açığı"), ("privdog", "PrivDog — bilinen güvenlik açığı"),
         ("fiddler", "Fiddler (geliştirici aracı)"), ("charles", "Charles Proxy (geliştirici aracı)"),
         ("mitmproxy", "mitmproxy (geliştirici aracı)"), ("portswigger", "Burp Suite (güvenlik testi aracı)"),
         ("burp", "Burp Suite (güvenlik testi aracı)"), ("kaspersky", "Kaspersky web koruması"),
         ("avast", "Avast web koruması"), ("avg ", "AVG web koruması"), ("eset", "ESET web koruması"),
         ("bitdefender", "Bitdefender web koruması"), ("zscaler", "Zscaler (kurum trafik denetimi)"),
         ("netskope", "Netskope (kurum trafik denetimi)"), ("forcepoint", "Forcepoint (kurum trafik denetimi)"),
         ("palo alto", "Palo Alto (kurum trafik denetimi)"), ("fortinet", "Fortinet (kurum trafik denetimi)"),
         ("fortigate", "Fortinet (kurum trafik denetimi)"), ("sophos", "Sophos (trafik denetimi)"),
         ("localhost", "yerel geliştirme sertifikası (ör. .NET / mkcert)"), ("mkcert", "mkcert (geliştirici aracı)")]


def blob_cert(blob):
    """Kayıt defterindeki 'Blob' değerinden DER sertifikayı çıkarır (özellik kimliği 0x20). Yoksa None."""
    off = 0
    while off + 12 <= len(blob):
        pid = int.from_bytes(blob[off:off + 4], "little")
        ln = int.from_bytes(blob[off + 8:off + 12], "little")
        data = blob[off + 12:off + 12 + ln]
        if pid == CERT_PROP:
            return bytes(data)
        off += 12 + ln
    return None


def describe(der):
    try:
        c = addrinfo.describe_cert(addrinfo._decode_der(der))
        return f'{c["subject"] or c["org"] or "?"} — veren: {c["issuer"] or "?"}' + (f' (bitiş {c["not_after"]})' if c["not_after"] else "")
    except Exception:
        return "(sertifika okunamadı)"


def read_store(hive, path):
    """-> {parmak izi: blob}"""
    out = {}
    try:
        with winreg.OpenKey(hive, path) as k:
            i = 0
            while True:
                try:
                    thumb = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(k, thumb) as ck:
                        out[thumb.upper()] = winreg.QueryValueEx(ck, "Blob")[0]
                except OSError:
                    out[thumb.upper()] = b""
    except OSError:
        pass
    return out


def snapshot(reader=read_store, describer=describe):
    """-> {"etiket|PARMAKİZİ": "konu — veren (bitiş)"}"""
    snap = {}
    for hive, path, label, _ in STORES:
        for thumb, blob in reader(hive, path).items():
            der = blob_cert(blob) if blob else None
            snap[f"{label}|{thumb}"] = describer(der) if der else "(sertifika okunamadı)"
    return snap


def hint(text):
    low = f" {text.lower()} "
    for k, v in KNOWN:
        if k in low:
            return v
    return ""


def diff(prev, cur, closed=False):
    """-> (uyarılar [(anahtar, düzey, ileti)], olaylar [(düzey, ileti)])"""
    alerts, events = [], []
    when = " (Gözcü kapalıyken)" if closed else ""
    if prev and not cur:            # okuma hatası: hepsi birden kaybolmaz
        return alerts, events
    for key in sorted(cur.keys() - prev.keys()):
        label, thumb = key.split("|", 1)
        desc = cur[key]
        h = hint(desc)
        alerts.append((("rootca", key), LEVEL.get(label, "warn"),
                       f"Güvenilir kök sertifikalara yeni bir sertifika eklendi{when} ({label} deposu): {desc}. "
                       + (f"Tanınan ürün: {h}. " if h else "")
                       + "Bu sertifikayla imzalanan her site bu bilgisayarda güvenli görünür ve şifreli trafiğiniz okunabilir. "
                       f"Siz ya da kurumunuz eklemediyseniz kaldırın (certmgr.msc; parmak izi {thumb[:16]}…)."))
    for key in sorted(prev.keys() - cur.keys()):
        events.append(("info", f"Güvenilir kök sertifika kaldırıldı{when}: {prev[key]} ({key.split('|', 1)[0]})"))
    return alerts, events
