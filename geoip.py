"""
SysDash - cevrimdisi IP -> ulke / ASN eslestirme.

Veri: DB-IP "IP to Country Lite" ve "IP to ASN Lite" (CC BY 4.0, https://db-ip.com).
Dosyalar geodata/ klasorunde durur: dbip-country-lite-YYYY-MM.csv.gz, dbip-asn-lite-YYYY-MM.csv.gz
"""
import csv
import glob
import gzip
import ipaddress
import os
import threading
import traceback
from array import array
from bisect import bisect_right


class _Table:
    """Siralanmis, ust uste binmeyen araliklar. IPv4: 32 bit, IPv6: ilk 64 bit."""

    def __init__(self):
        self.s4, self.e4, self.v4 = array("I"), array("I"), array("I")
        self.s6, self.e6, self.v6 = array("Q"), array("Q"), array("I")

    def add(self, a, b, v):
        try:
            if ":" in a:
                self.s6.append(int(ipaddress.IPv6Address(a)) >> 64)
                self.e6.append(int(ipaddress.IPv6Address(b)) >> 64)
                self.v6.append(v)
            else:
                self.s4.append(int(ipaddress.IPv4Address(a)))
                self.e4.append(int(ipaddress.IPv4Address(b)))
                self.v4.append(v)
        except ValueError:
            pass

    def find(self, ip):
        if ip.version == 6:
            x = int(ip) >> 64
            s, e, v = self.s6, self.e6, self.v6
        else:
            x = int(ip)
            s, e, v = self.s4, self.e4, self.v4
        i = bisect_right(s, x) - 1
        if i >= 0 and x <= e[i]:
            return v[i]
        return None


DL_BASE = "https://download.db-ip.com/free/"
DL_KINDS = ("country", "asn")
DL_MAX_BYTES = 200 * 1024 * 1024      # beklenenden çok büyük yanıtı kes (dosyalar ~5-15 MB)


def month_candidates(today=None, n=3):
    """Bu ay ve önceki aylar: ["2026-12", "2026-11", "2026-10"]. Ayın ilk günlerinde yeni dosya henüz yoktur."""
    import datetime
    d = today or datetime.date.today()
    y, m = d.year, d.month
    out = []
    for _ in range(n):
        out.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return out


def download_latest(folder, progress=None, opener=None, today=None, timeout=60):
    """DB-IP Lite ülke ve ASN dosyalarının en yenisini `folder` içine indirir.

    -> {"files": [adlar], "new": yeni indirilen sayısı}. Hiçbiri bulunamazsa/indirilemezse RuntimeError.
    Yalnızca kullanıcı panelden istediğinde çağrılır; download.db-ip.com dışında bir yere bağlanmaz.
    """
    import urllib.error
    import urllib.request
    opener = opener or urllib.request.urlopen
    os.makedirs(folder, exist_ok=True)
    got, new = [], 0
    for kind in DL_KINDS:
        found, last_err = None, "dosya bulunamadı"
        for ym in month_candidates(today):
            name = f"dbip-{kind}-lite-{ym}.csv.gz"
            dest = os.path.join(folder, name)
            if os.path.isfile(dest) and os.path.getsize(dest) > 1024:
                found = name                      # en yeni dosya zaten var
                break
            if progress:
                progress(f"{name} indiriliyor…")
            tmp = dest + ".tmp"
            try:
                req = urllib.request.Request(DL_BASE + name, headers={"User-Agent": "Gozcu"})
                size = 0
                with opener(req, timeout=timeout) as r, open(tmp, "wb") as f:
                    while True:
                        chunk = r.read(256 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > DL_MAX_BYTES:
                            raise RuntimeError("dosya beklenenden çok büyük")
                        f.write(chunk)
                with open(tmp, "rb") as f:
                    if f.read(2) != b"\x1f\x8b":          # gzip değil (hata sayfası vb.)
                        raise RuntimeError("indirilen dosya gzip değil")
                os.replace(tmp, dest)
                found, new = name, new + 1
                break
            except urllib.error.HTTPError as e:
                last_err = f"HTTP {e.code}"
                if e.code not in (403, 404):              # bu ay henüz yayımlanmamışsa bir önceki ayı dene
                    break
            except (urllib.error.URLError, OSError, RuntimeError) as e:
                last_err = str(getattr(e, "reason", e))
                break
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        if not found:
            raise RuntimeError(f"{kind} veritabanı indirilemedi: {last_err}")
        got.append(found)
        # eskileri temizle: en yeni iki ay kalsın
        old = sorted(glob.glob(os.path.join(folder, f"dbip-{kind}-lite-*.csv.gz")), key=os.path.basename)
        for p in old[:-2]:
            try:
                os.remove(p)
            except OSError:
                pass
    return {"files": got, "new": new}


def _latest(folders, name_pattern):
    """Birden fazla klasorde arar; dosya adindaki tarihe (YYYY-MM) gore en yenisini dondurur."""
    files = [f for d in folders for f in glob.glob(os.path.join(d, name_pattern))]
    files.sort(key=lambda f: os.path.basename(f))
    return files[-1] if files else None


class GeoIP:
    def __init__(self, folder):
        self.folders = [folder] if isinstance(folder, str) else list(folder)
        self.folder = self.folders[0]
        self.ready = False
        self.status = "yüklenmedi"
        self.cc = {}        # ulke kodu <-> sayi
        self.cc_list = [""]
        self.orgs = [""]    # kuruluş adları
        self.org_idx = {}
        self.country = _Table()
        self.asn = _Table()
        self.asn_of = array("I")   # asn tablosunda deger = org indeksi
        self.asn_num = array("I")
        self.source = ""

    def start(self):
        threading.Thread(target=self._load, daemon=True).start()

    def reload(self):
        """Dosyaları yeniden okur (yeni veritabanı indirildikten sonra). Yükleme sürerken eski veri kullanılır."""
        new = GeoIP(self.folders)
        new._load()
        if new.ready:
            self.__dict__.update(new.__dict__)
        else:
            self.status = new.status
        return new.ready

    def _load(self):
        try:
            cf = _latest(self.folders, "dbip-country-lite-*.csv.gz")
            af = _latest(self.folders, "dbip-asn-lite-*.csv.gz")
            if not cf and not af:
                self.status = "veritabanı dosyası yok (geodata klasörü)"
                return
            if cf:
                with gzip.open(cf, "rt", encoding="utf-8", newline="") as f:
                    for row in csv.reader(f):
                        if len(row) < 3:
                            continue
                        code = row[2]
                        i = self.cc.get(code)
                        if i is None:
                            i = self.cc[code] = len(self.cc_list)
                            self.cc_list.append(code)
                        self.country.add(row[0], row[1], i)
            if af:
                with gzip.open(af, "rt", encoding="utf-8", newline="") as f:
                    for row in csv.reader(f):
                        if len(row) < 4 or not row[2].isdigit():
                            continue
                        org = row[3]
                        j = self.org_idx.get(org)
                        if j is None:
                            j = self.org_idx[org] = len(self.orgs)
                            self.orgs.append(org)
                        self.asn.add(row[0], row[1], len(self.asn_num))
                        self.asn_num.append(int(row[2]))
                        self.asn_of.append(j)
            self.source = ", ".join(os.path.basename(x) for x in (cf, af) if x)
            self.ready = True
            self.status = "ok"
        except Exception:
            traceback.print_exc()
            self.status = "yüklenemedi"

    def ranges(self, cc):
        """Ulkenin birlesik adres araliklari: ["a.b.c.d-e.f.g.h", ...] (IPv4 + IPv6 /64 sinirli)."""
        ci = self.cc.get(cc)
        if not ci or not self.ready:
            return []
        out = []
        t = self.country
        cur = None
        for s, e, v in zip(t.s4, t.e4, t.v4):
            if v != ci:
                continue
            if cur and s <= cur[1] + 1:
                cur[1] = max(cur[1], e)
            else:
                if cur:
                    out.append(cur)
                cur = [s, e]
        if cur:
            out.append(cur)
        res = [f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}" for a, b in out]
        cur = None
        out6 = []
        for s, e, v in zip(t.s6, t.e6, t.v6):
            if v != ci:
                continue
            if cur and s <= cur[1] + 1:
                cur[1] = max(cur[1], e)
            else:
                if cur:
                    out6.append(cur)
                cur = [s, e]
        if cur:
            out6.append(cur)
        for a, b in out6:
            res.append(f"{ipaddress.IPv6Address(a << 64)}-{ipaddress.IPv6Address((b << 64) | ((1 << 64) - 1))}")
        return res

    def lookup(self, ip):
        """-> {"cc": "DE", "asn": 13335, "org": "Cloudflare, Inc."} ya da None"""
        if not self.ready:
            return None
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return None
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_private or a.is_loopback or a.is_link_local or a.is_multicast:
            return None
        out = {}
        ci = self.country.find(a)
        if ci:
            code = self.cc_list[ci]
            if code and code != "ZZ":
                out["cc"] = code
        ai = self.asn.find(a)
        if ai is not None:
            out["asn"] = self.asn_num[ai]
            out["org"] = self.orgs[self.asn_of[ai]]
        return out or None
