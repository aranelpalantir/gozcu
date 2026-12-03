"""
Gözcü - adres inceleme: "bu IP / alan adı ne?"

İki tür bilgi vardır:
  - çevrimdışı: Gözcü'nün zaten bildikleri (kim bağlandı, ne kadar veri, ülke/kuruluş, engelli mi). sysdash.py toplar.
  - çevrimiçi: yalnızca kullanıcı düğmesine bastığında, tek tek çalışan sorgular (bu modül):
      kayıt bilgisi (RDAP), DNS kayıtları, TLS sertifikası, ping, rota izleme.
    Her çevrimiçi sorgu incelenen adresi üçüncü bir tarafa ya da hedefin kendisine gösterir; bu yüzden hiçbiri
    kendiliğinden çalışmaz ve toplu sorgu yoktur. İnternetteki adreslere port taraması bilerek yoktur.

Hedef, komut satırına ya da adrese gitmeden önce `parse_target` ile doğrulanır: yalnızca geçerli bir IP adresi ya da
alan adı kabul edilir.
"""
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import hostsfile
import syspath

RDAP = "https://rdap.org/{kind}/{value}"
CREATE_NO_WINDOW = 0x08000000
YOUNG_DAYS = 30                   # bundan yeni alan adı "yeni kayıt" diye işaretlenir
_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def parse_target(value):
    """-> ("ip", "8.8.8.8") | ("domain", "ornek.com") | (None, "")"""
    v = str(value or "").strip().strip("[]")
    try:
        return "ip", str(ipaddress.ip_address(v.split("%")[0]))
    except ValueError:
        pass
    d = hostsfile.normalize_domain(v)
    return ("domain", d) if d else (None, "")


def is_internet(ip):
    """İnternette yönlendirilen bir adres mi? (özel ağ, Tailscale, loopback, çoklu yayın değil)"""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified
                or a.is_reserved or (a.version == 4 and a in _CGNAT))


# ---- kayıt bilgisi (RDAP: WHOIS'in yapılandırılmış hâli)
def _vcard(entity, field):
    try:
        for item in entity["vcardArray"][1]:
            if item[0] == field and item[3]:
                return str(item[3] if not isinstance(item[3], list) else " ".join(x for x in item[3] if x))
    except (KeyError, IndexError, TypeError):
        pass
    return ""


def _entities(data, role):
    out = []
    for e in data.get("entities") or []:
        if not isinstance(e, dict):
            continue
        if role in (e.get("roles") or []):
            name = _vcard(e, "fn") or _vcard(e, "org") or str(e.get("handle") or "")
            if name:
                out.append(name)
        out += _entities(e, role)
    return out


def parse_rdap(kind, data, now=None):
    """RDAP yanıtından panelde gösterilecek alanları çıkarır."""
    now = now or time.time()
    ev = {}
    for e in data.get("events") or []:
        if isinstance(e, dict) and e.get("eventAction") and e.get("eventDate"):
            ev[str(e["eventAction"]).lower()] = str(e["eventDate"])
    out = {"kind": kind, "created": ev.get("registration", ""), "changed": ev.get("last changed", ""),
           "expires": ev.get("expiration", ""), "status": [str(s) for s in (data.get("status") or [])][:6]}
    if kind == "domain":
        out["name"] = str(data.get("ldhName") or "").lower()
        out["registrar"] = (_entities(data, "registrar") or [""])[0]
        out["nameservers"] = sorted({str(n.get("ldhName") or "").lower() for n in data.get("nameservers") or []
                                     if isinstance(n, dict) and n.get("ldhName")})[:8]
        out["age_days"] = None
        if out["created"]:
            try:
                t = time.mktime(time.strptime(out["created"][:10], "%Y-%m-%d"))
                out["age_days"] = max(0, int((now - t) // 86400))
            except ValueError:
                pass
        out["young"] = out["age_days"] is not None and out["age_days"] < YOUNG_DAYS
    else:
        out["name"] = str(data.get("name") or "")
        out["handle"] = str(data.get("handle") or "")
        out["range"] = " – ".join(x for x in (str(data.get("startAddress") or ""), str(data.get("endAddress") or "")) if x)
        out["country"] = str(data.get("country") or "")
        out["org"] = ", ".join(dict.fromkeys(_entities(data, "registrant") + _entities(data, "administrative")))[:200]
        out["abuse"] = ", ".join(dict.fromkeys(_entities(data, "abuse")))[:200]
    return out


def rdap(kind, value, opener=None, timeout=12):
    """Kayıt bilgisini rdap.org üzerinden (yetkili sunucuya yönlendirir) sorgular. Hata -> RuntimeError."""
    if kind == "ip" and not is_internet(value):
        raise RuntimeError("Bu adres internette kayıtlı değil (yerel / özel ağ adresi)")
    url = RDAP.format(kind=kind, value=urllib.parse.quote(value, safe=":."))
    req = urllib.request.Request(url, headers={"User-Agent": "Gozcu", "Accept": "application/rdap+json, application/json"})
    try:
        with (opener or urllib.request.urlopen)(req, timeout=timeout) as r:
            data = json.loads(r.read(1024 * 1024).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raise RuntimeError("Kayıt bulunamadı (bu uzantı RDAP desteklemiyor olabilir)" if e.code == 404
                           else f"Kayıt sunucusu yanıtı: HTTP {e.code}")
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError(f"Bağlantı kurulamadı: {getattr(e, 'reason', e)}")
    except ValueError:
        raise RuntimeError("Kayıt sunucusunun yanıtı çözülemedi")
    if not isinstance(data, dict):
        raise RuntimeError("Kayıt sunucusunun yanıtı beklenen biçimde değil")
    return parse_rdap(kind, data)


# ---- TLS sertifikası
def _flat(name):
    """ssl'in ((('commonName','x'),),) biçimini {'commonName': 'x'} yapar."""
    out = {}
    for rdn in name or ():
        for k, v in rdn:
            out.setdefault(k, v)
    return out


def describe_cert(cert, now=None):
    """ssl.getpeercert() sözlüğünden özet."""
    now = now or time.time()
    subj, iss = _flat(cert.get("subject")), _flat(cert.get("issuer"))
    out = {"subject": subj.get("commonName") or subj.get("organizationName") or "",
           "org": subj.get("organizationName", ""),
           "issuer": " · ".join(x for x in (iss.get("organizationName"), iss.get("commonName")) if x),
           "names": [v for k, v in cert.get("subjectAltName") or () if k in ("DNS", "IP Address")][:12],
           "not_before": cert.get("notBefore", ""), "not_after": cert.get("notAfter", ""), "days_left": None,
           "self_signed": bool(subj) and subj == iss}
    try:
        out["days_left"] = int((ssl.cert_time_to_seconds(out["not_after"]) - now) // 86400)
    except (ValueError, TypeError):
        pass
    return out


def _decode_der(der):
    """Doğrulanamayan sertifikayı da okuyabilmek için: DER -> ssl'in sözlük biçimi."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(path)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def host_matches(host, names):
    """Sertifikanın kapsadığı adlar bu alan adını içeriyor mu? (*.ornek.com yalnızca tek düzey alt adı kapsar)"""
    host = host.lower().rstrip(".")
    for n in names:
        n = str(n).lower().rstrip(".")
        if n == host:
            return True
        if n.startswith("*.") and "." in host and host.split(".", 1)[1] == n[2:]:
            return True
    return False


def tls_cert(kind, value, port=443, timeout=7, verify_chain=None, now=None):
    """Hedefin 443 portundaki sertifikasını okur ve neden geçersiz olduğunu (varsa) söyler. Hata -> RuntimeError.

    verify_chain(der) -> (güvenilir mi, neden): zincir doğrulaması. Windows'ta sysdash.py işletim sisteminin kendi
    zincir doğrulayıcısını verir; Python'un doğrulaması Windows kök deposundaki henüz indirilmemiş kökleri
    tanımadığı için geçerli sertifikalara "geçersiz" diyebiliyor.
    """
    sni = value if kind == "domain" else None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE       # önce sertifikayı al; denetim aşağıda
        with socket.create_connection((value, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as s:
                der, ver = s.getpeercert(binary_form=True), s.version()
    except ssl.SSLError as e:
        raise RuntimeError(f"TLS kurulamadı: {e.reason or e}")
    except (OSError, ValueError) as e:
        raise RuntimeError(f"{port} portuna bağlanılamadı: {getattr(e, 'strerror', None) or e}")
    if not der:
        raise RuntimeError("Sunucu sertifika göndermedi")
    info = describe_cert(_decode_der(der), now)
    problems = []
    if info["days_left"] is not None and info["days_left"] < 0:
        problems.append("süresi dolmuş")
    if kind == "domain" and not host_matches(value, info["names"] or [info["subject"]]):
        problems.append("sertifika bu alan adı için verilmemiş")
    if info["self_signed"]:
        problems.append("kendinden imzalı")
    chain = "denetlenmedi"
    if verify_chain is not None and not info["self_signed"]:
        try:
            ok, why = verify_chain(der)
            chain = "güvenilir" if ok else (why or "güvenilmiyor")
            if not ok:
                problems.append("zincir: " + (why or "güvenilmiyor"))
        except Exception as e:
            chain = f"denetlenemedi ({e})"
    return {"valid": not problems, "error": "; ".join(problems), "chain": chain, "tls": ver, **info}


# ---- ping / rota izleme (Windows komutları; hedef doğrulanmış IP ya da alan adıdır)
def _run(args, timeout):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, cwd=syspath.SYS32,
                           creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
    except subprocess.TimeoutExpired as e:
        out = e.stdout or b""
        return _decode(out) + "\n(süre doldu)"
    except OSError as e:
        raise RuntimeError(f"Komut çalıştırılamadı: {e}")
    return _decode(r.stdout or b"") or _decode(r.stderr or b"")


def _decode(raw):
    for enc in ("utf-8", "cp857", "cp1254"):       # ping/tracert çıktısı konsol kod sayfasındadır
        try:
            return raw.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1", "replace").strip()


def ping(value, runner=_run):
    return runner([syspath.exe("PING.EXE"), "-n", "4", "-w", "1500", value], 25)[-4000:]


def traceroute(value, runner=_run):
    return runner([syspath.exe("TRACERT.EXE"), "-d", "-h", "15", "-w", "700", value], 55)[-6000:]


def reputation_links(kind, value):
    """Yalnızca bağlantı: sorguyu kullanıcı kendi tarayıcısında açar, Gözcü hiçbir şey göndermez."""
    q = urllib.parse.quote(value, safe="")
    links = [("VirusTotal", f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else 'domain'}/{q}")]
    if kind == "ip":
        links.append(("AbuseIPDB", f"https://www.abuseipdb.com/check/{q}"))
    else:
        links.append(("urlscan.io", f"https://urlscan.io/domain/{q}"))
    return [{"name": n, "url": u} for n, u in links]
