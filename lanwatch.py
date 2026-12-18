"""
Gözcü - yerel ağ: cihaz envanteri, üretici adı, ağ geçidi taklidi (ARP zehirlenmesi), yönlendiricide UPnP ile
internete açılmış portlar, ağ taraması, bir cihazın açık portları ve Wi-Fi güvenliği.

Ne kendiliğinden, ne elle çalışır:
  - kendiliğinden (pasif ya da yalnızca yönlendiriciyle konuşur): ARP tablosunu okuma, envanter, ağ geçidi denetimi,
    UPnP port listesi (yönlendiriciye sorulur), Wi-Fi şifreleme türü; ayrıca kendi ağınızdaki (Özel / güvenilen)
    çevrimiçi cihazlara birkaç saatte bir tek bir mDNS / NetBIOS ad sorgusu;
  - yalnızca kullanıcı düğmeye basınca: alt ağı tarama (her adrese ARP isteği) ve bir cihazın portlarına bakma.
    İkisi de yalnızca özel ağ adreslerinde çalışır ve Windows'un "Ortak" saydığı ağlarda (kafe, otel...) reddedilir.
İnternetteki adreslere tarama yoktur.
"""
import csv
import ctypes
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

# ---------------------------------------------------------------------------
# MAC adresleri ve üretici (IEEE OUI listesi, çevrimdışı)
# ---------------------------------------------------------------------------
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_FILE = "oui.csv"
OUI_MAX_BYTES = 30 * 1024 * 1024
VIRTUAL_NIC = ("vethernet", "virtualbox", "vmware", "hyper-v", "loopback", "tailscale", "wsl", "docker", "bluetooth")


NEIGHBOR_STATES = {0: "Unreachable", 1: "Incomplete", 2: "Probe", 3: "Delay", 4: "Stale", 5: "Reachable", 6: "Permanent"}


class _MIB_IPNET_ROW2(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_ubyte * 28), ("ifindex", ctypes.c_ulong), ("luid", ctypes.c_ulonglong),
                ("phys", ctypes.c_ubyte * 32), ("physlen", ctypes.c_ulong), ("state", ctypes.c_int),
                ("flags", ctypes.c_ubyte), ("reach", ctypes.c_ulong)]


def arp_table():
    """IPv4 komşu (ARP) tablosu: [{"ip", "mac", "state", "nic"}]. Get-NetNeighbor ile aynı veriyi iphlpapi'den okur;
    PowerShell başlatmak saniyeler sürdüğü için 30 sn'de bir çalışan izleyicide belirgin CPU yüküydü."""
    ip = ctypes.WinDLL("iphlpapi")
    ptr = ctypes.c_void_p()
    if ip.GetIpNetTable2(2, ctypes.byref(ptr)) != 0:          # AF_INET
        raise OSError("GetIpNetTable2 başarısız")
    try:
        n = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_ulong)).contents.value
        rows = ctypes.cast(ptr.value + 8, ctypes.POINTER(_MIB_IPNET_ROW2 * n)).contents if n else ()
        alias, out = {}, []
        for r in rows:
            if r.state == 0 or r.physlen != 6:
                continue
            mac = "-".join(f"{b:02X}" for b in r.phys[:6])
            if mac in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF"):
                continue
            if r.luid not in alias:
                buf = ctypes.create_unicode_buffer(257)
                luid = ctypes.c_ulonglong(r.luid)
                alias[r.luid] = buf.value if ip.ConvertInterfaceLuidToAlias(ctypes.byref(luid), buf, 257) == 0 else str(r.ifindex)
            out.append({"ip": socket.inet_ntoa(bytes(r.addr[4:8])), "mac": mac,
                        "state": NEIGHBOR_STATES.get(r.state, str(r.state)), "nic": alias[r.luid]})
        return out
    finally:
        ip.FreeMibTable(ptr)


def norm_mac(mac):
    """'aa:bb:cc:dd:ee:ff' / 'AA-BB-...' -> 'AA-BB-CC-DD-EE-FF'; geçersizse ''."""
    h = re.sub(r"[^0-9A-Fa-f]", "", str(mac or ""))
    if len(h) != 12:
        return ""
    return "-".join(h[i:i + 2] for i in range(0, 12, 2)).upper()


def is_random_mac(mac):
    """Yerel yönetilen (rastgele / özel) MAC: telefonların Wi-Fi gizlilik özelliği."""
    m = norm_mac(mac)
    return bool(m) and bool(int(m[:2], 16) & 2)


def is_unicast(mac):
    m = norm_mac(mac)
    return bool(m) and not int(m[:2], 16) & 1 and m not in ("00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF")


class Oui:
    def __init__(self, folders):
        self.folders = [folders] if isinstance(folders, str) else list(folders)
        self.folder = self.folders[0]
        self.table = {}
        self.ready = False
        self.status = "yüklenmedi"
        self.source = ""

    def path(self):
        for d in self.folders:
            p = os.path.join(d, OUI_FILE)
            if os.path.isfile(p):
                return p
        return ""

    def load(self):
        p = self.path()
        if not p:
            self.status = "üretici listesi yok"
            return False
        try:
            with open(p, "r", encoding="utf-8", errors="replace", newline="") as f:
                self.table = parse_oui_csv(f)
            self.ready, self.status = bool(self.table), ("ok" if self.table else "liste boş")
            self.source = f"{os.path.basename(p)} ({len(self.table)} kayıt, {time.strftime('%d.%m.%Y', time.localtime(os.path.getmtime(p)))})"
        except OSError as e:
            self.status = f"okunamadı: {e}"
        return self.ready

    def vendor(self, mac):
        m = norm_mac(mac)
        if not m:
            return ""
        if is_random_mac(m):
            return ""
        return self.table.get(m.replace("-", "")[:6], "")


def parse_oui_csv(f):
    """IEEE oui.csv: Registry,Assignment,Organization Name,Organization Address -> {'A1B2C3': 'Ad'}"""
    out = {}
    for row in csv.reader(f):
        if len(row) >= 3 and len(row[1]) == 6 and re.fullmatch(r"[0-9A-Fa-f]{6}", row[1]):
            out[row[1].upper()] = " ".join(row[2].split())[:80]
    return out


def download_oui(folder, opener=None, timeout=60):
    """IEEE üretici listesini indirir (yalnızca kullanıcı isteyince). -> kayıt sayısı; hata -> RuntimeError."""
    opener = opener or urllib.request.urlopen
    os.makedirs(folder, exist_ok=True)
    dest = os.path.join(folder, OUI_FILE)
    tmp = dest + ".tmp"
    try:
        req = urllib.request.Request(OUI_URL, headers={"User-Agent": "Gozcu"})
        size = 0
        with opener(req, timeout=timeout) as r, open(tmp, "wb") as f:
            while True:
                chunk = r.read(256 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > OUI_MAX_BYTES:
                    raise RuntimeError("dosya beklenenden çok büyük")
                f.write(chunk)
        with open(tmp, "r", encoding="utf-8", errors="replace", newline="") as f:
            n = len(parse_oui_csv(f))
        if n < 1000:
            raise RuntimeError("indirilen dosya üretici listesine benzemiyor")
        os.replace(tmp, dest)
        return n
    except RuntimeError:
        raise
    except Exception as e:
        raise RuntimeError(f"indirilemedi: {getattr(e, 'reason', None) or e}")
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Cihaz envanteri ve ağ geçidi geçmişi (kalıcı)
# ---------------------------------------------------------------------------
class Inventory:
    """lan_devices.json: {"devices": {mac: {...}}, "gateways": {"ağ|ip": [mac, ...]}, "upnp": [...], "seeded": bool}"""

    def __init__(self, path, clock=time.time):
        self.path, self.clock = path, clock
        self.lock = threading.Lock()
        self.devices, self.gateways, self.upnp, self.seeded, self.trusted = {}, {}, None, False, set()
        self.nets, self.dups = {}, set()      # ağ anahtarı -> ilk görülme; bilinen "aynı MAC başka adreste" imzaları
        self._file_lock = threading.Lock()
        try:
            with open(path, "r", encoding="utf-8") as f:
                d = json.load(f)
            self.devices = {norm_mac(k): v for k, v in (d.get("devices") or {}).items() if norm_mac(k) and isinstance(v, dict)}
            self.gateways = {k: [norm_mac(m) for m in v if norm_mac(m)] for k, v in (d.get("gateways") or {}).items() if isinstance(v, list)}
            # {"router": ip|mac, "keys": [...]}; eski sürümler yalnızca liste yazardı (yönlendirici bilinmiyor)
            u = d.get("upnp")
            self.upnp = u if isinstance(u, dict) else ({"router": "", "keys": u} if isinstance(u, list) else None)
            self.seeded = bool(d.get("seeded"))
            self.trusted = {str(x) for x in d.get("trusted") or [] if isinstance(x, str)}
            self.nets = {str(k): float(v) for k, v in (d.get("nets") or {}).items() if isinstance(v, (int, float))}
            self.dups = {str(x) for x in d.get("dups") or [] if isinstance(x, str)}
        except (OSError, ValueError, AttributeError, TypeError):
            pass

    def save(self):
        with self.lock:           # metne çevirme kilit altında: başka iş parçacığı sözlükleri o sırada değiştirmesin
            text = json.dumps({"devices": self.devices, "gateways": self.gateways, "upnp": self.upnp, "seeded": self.seeded,
                               "trusted": sorted(self.trusted), "nets": self.nets, "dups": sorted(self.dups)},
                              ensure_ascii=False)
        tmp = self.path + ".tmp"
        with self._file_lock:     # aynı .tmp dosyasına iki iş parçacığı birden yazmasın
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(text)
                os.replace(tmp, self.path)
            except OSError:
                pass

    def net_first(self, key, now=None):
        """Bu ağın ilk görüldüğü zaman (ilk çağrıda şimdi olarak kaydedilir)."""
        now = now or self.clock()
        with self.lock:
            if key not in self.nets:
                if len(self.nets) > 300:
                    for k in sorted(self.nets, key=self.nets.get)[:100]:
                        del self.nets[k]
                self.nets[key] = now
            return self.nets[key]

    def observe(self, seen, now=None):
        """seen: [{"mac", "ip", "nic"}]. Envanteri günceller; daha önce hiç görülmemiş MAC'leri döndürür."""
        now = now or self.clock()
        new = []
        with self.lock:
            for s in seen:
                mac = norm_mac(s.get("mac"))
                ip = str(s.get("ip") or "")
                if not mac or not is_unicast(mac) or not ip:
                    continue
                d = self.devices.get(mac)
                if d is None:
                    d = self.devices[mac] = {"mac": mac, "first": now, "label": "", "known": False, "ips": []}
                    new.append(mac)
                d["last"], d["ip"], d["nic"] = now, ip, str(s.get("nic") or "")
                if ip not in d["ips"]:
                    d["ips"] = (d["ips"] + [ip])[-5:]
            if len(self.devices) > 2000:       # çok kalabalık / rastgele MAC'li ağlar: en eskileri at
                for mac in sorted(self.devices, key=lambda m: self.devices[m].get("last", 0))[:500]:
                    if not self.devices[mac].get("known") and not self.devices[mac].get("label"):
                        del self.devices[mac]
        return new

    def set_meta(self, mac, label=None, known=None):
        mac = norm_mac(mac)
        with self.lock:
            d = self.devices.get(mac)
            if d is None:
                return False
            if label is not None:
                d["label"] = " ".join(str(label).split())[:60]
            if known is not None:
                d["known"] = bool(known)
        self.save()
        return True

    NAME_TTL, NAME_RETRY = 6 * 3600, 3600       # bulunan ad 6 saatte, bulunamayan 1 saatte bir yeniden sorulur

    def name_due(self, mac, now=None):
        now = now or self.clock()
        with self.lock:
            d = self.devices.get(norm_mac(mac))
            if d is None:
                return False
            if "name_t" not in d:
                return True
            return now - d["name_t"] > (self.NAME_TTL if d.get("name") else self.NAME_RETRY)

    def set_name(self, mac, name, src, now=None):
        """Sorgu sonucu; boş sonuç önceki adı silmez (cihaz o an cevap vermemiş olabilir)."""
        with self.lock:
            d = self.devices.get(norm_mac(mac))
            if d is None:
                return
            d["name_t"] = now or self.clock()
            if name:
                d["name"], d["name_src"] = clean_name(name), src

    def set_trust(self, key, trust):
        """key: "ağ adı|yönlendirici MAC". Aynı adlı başka bir ağ (farklı yönlendirici) bu onayı devralmaz."""
        with self.lock:
            (self.trusted.add if trust else self.trusted.discard)(key)
        self.save()

    def forget(self, mac):
        with self.lock:
            ok = self.devices.pop(norm_mac(mac), None) is not None
        if ok:
            self.save()
        return ok


def check_gateways(inv, gateways, arp, network_of):
    """Ağ geçidi taklidi (ARP zehirlenmesi) belirtileri.
    gateways: [{"ip", "nic"}]   arp: [{"ip", "mac", "nic"}]   network_of(nic) -> ağın adı (ör. Wi-Fi adı)
    -> [(anahtar, düzey, ileti, ağ geçidi ip)]; envanterdeki ağ geçidi geçmişini günceller.

    Geçmiş listesinin ilk öğesi bu ağda ilk görülen (asıl) yönlendiricidir; son öğesi en son görülen MAC'tir.
    En son görülenden farklı ve asıl yönlendirici olmayan bir MAC'e geçiş uyarı üretir: böylece aynı saldırgan
    geri geldiğinde de uyarılır, ama asıl yönlendiriciye geri dönüş uyarı üretmez."""
    out = []
    by_ip = {}
    for a in arp:
        by_ip.setdefault((a.get("nic"), a.get("ip")), norm_mac(a.get("mac")))
    dirty = False
    for g in gateways:
        ip, nic = g.get("ip"), g.get("nic")
        mac = by_ip.get((nic, ip))
        if not mac or not is_unicast(mac):
            continue
        net = network_of(nic) or nic or "?"
        key = f"{net}|{ip}"
        with inv.lock:
            hist = inv.gateways.setdefault(key, [])
            prev = hist[-1] if hist else None
            base = hist[0] if hist else mac
            if prev != mac:
                if not hist:
                    hist.append(mac)                    # bu ağda ilk görülen: asıl yönlendirici
                else:
                    if mac in hist[1:]:                 # yalnızca sonraki kayıtlardan çıkar; asıl yönlendirici (0) kalır
                        del hist[1 + hist[1:].index(mac)]
                    hist.append(mac)                    # en son görülen olarak sona ekle
                    hist[1:] = hist[1:][-5:]            # asıl yönlendirici + son 5 geçiş
                dirty = True
        if prev is not None and prev != mac and mac != base:
            # Telefon erişim noktaları her seferinde rastgele MAC kullanır: bu durumda düzey düşük tutulur.
            hotspot = is_random_mac(mac) or is_random_mac(prev)
            out.append((("arp", "gwmac", key, mac), "warn" if hotspot else "high",
                        f"Ağ geçidinin MAC adresi değişti ({net}, {ip}): {prev} → {mac}. Aynı ağdaki bir cihaz kendini "
                        f"yönlendirici gibi tanıtıyor olabilir (ARP zehirlenmesi; trafiğiniz onun üzerinden geçer). "
                        + ("Adres rastgele (özel) bir MAC: telefonla internet paylaşımı kullanıyorsanız bu olağandır."
                           if hotspot else "Yönlendiriciyi yeni değiştirdiyseniz bu uyarıyı yok sayabilirsiniz."), ip))
        others = sorted(a.get("ip") for a in arp if a.get("nic") == nic and norm_mac(a.get("mac")) == mac and a.get("ip") != ip)
        fresh = []
        with inv.lock:
            for o in others:
                sig = f"{key}|{mac}|{o}"
                if sig not in inv.dups:
                    inv.dups.add(sig)
                    dirty = True
                    if prev is not None:          # ağ ilk görüldüğünde var olanlar referanstır (tekrarlayıcı, çok adresli yönlendirici)
                        fresh.append(o)
            if len(inv.dups) > 500:
                inv.dups = set(sorted(inv.dups)[-250:])
        if fresh:
            out.append((("arp", "gwdup", key, mac, fresh[0]), "warn",
                        f"Ağ geçidinin MAC adresi ({mac}) aynı ağda başka bir adreste de görünmeye başladı: {', '.join(fresh[:3])} ({net}). "
                        f"Bu, ARP zehirlenmesinin tipik belirtisidir; ama bazı yönlendiriciler ve tekrarlayıcılar birden çok adres kullanır.", ip))
    if dirty:
        inv.save()
    return out


# ---------------------------------------------------------------------------
# UPnP: yönlendiricide internete açılmış portlar
# ---------------------------------------------------------------------------
SSDP_ADDR = ("239.255.255.250", 1900)
IGD_ST = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
WAN_SERVICES = ("urn:schemas-upnp-org:service:WANIPConnection:2", "urn:schemas-upnp-org:service:WANIPConnection:1",
                "urn:schemas-upnp-org:service:WANPPPConnection:1")
UPNP_MAX_ENTRIES = 128


# ---------------------------------------------------------------------------
# Cihazın ağdaki adı: mDNS (Apple, Android, yazıcı, Chromecast...) ve NetBIOS (Windows, NAS) - yalnızca o cihaza
# giden tek bir UDP sorgusu; internete çıkmaz. Ters DNS (modemin DHCP'den bildiği ad) sysdash'teki rdns ile gelir.
# ---------------------------------------------------------------------------
NAME_MAX = 63


def clean_name(s):
    """Ağdan gelen adı gösterilebilir yapar: denetim karakterleri, '.local' eki ve boşluk fazlası atılır."""
    s = "".join(ch for ch in str(s or "") if ch.isprintable()).strip().rstrip(".")
    if s.lower().endswith(".local"):
        s = s[:-6]
    s = " ".join(s.split())[:NAME_MAX]
    return "" if s.lower() in ("", "localhost", "unknown", "*") else s


def _udp_ask(ip, port, payload, timeout, sock_factory=None):
    """Tek UDP sorgusu; yalnızca sorulan adresten gelen ilk cevabı döndürür (ya da b'')."""
    s = (sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)))()
    try:
        s.settimeout(timeout)
        s.sendto(payload, (ip, port))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, (src, _) = s.recvfrom(2048)
            except (socket.timeout, OSError):
                return b""
            if src == ip:
                return data
    except OSError:
        pass
    finally:
        s.close()
    return b""


def _dns_name(buf, off, depth=0):
    """DNS adını (sıkıştırma işaretçileri dahil) okur. -> (ad, sonraki konum). Bozuk pakette ValueError."""
    labels, end = [], None
    for _ in range(64):                      # işaretçi döngüsüne karşı sınır
        if off >= len(buf):
            raise ValueError("kısa paket")
        n = buf[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                raise ValueError("kısa paket")
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | buf[off + 1]
            continue
        labels.append(buf[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
    else:
        raise ValueError("işaretçi döngüsü")
    return ".".join(labels), (end if end is not None else off)


def mdns_query(ip):
    """'d.c.b.a.in-addr.arpa' PTR sorgusu (cihazın 5353 portuna doğrudan, tek seferlik 'legacy unicast')."""
    q = b"".join(bytes([len(p)]) + p.encode() for p in reversed(ip.split("."))) + b"\x07in-addr\x04arpa\x00"
    return struct.pack(">HHHHHH", 0x4D44, 0, 1, 0, 0, 0) + q + struct.pack(">HH", 12, 1)


def parse_mdns(data):
    """mDNS cevabındaki ilk PTR kaydının hedef adı. -> '' ya da ad"""
    try:
        if len(data) < 12:
            return ""
        _, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
        if not flags & 0x8000:               # cevap değil
            return ""
        off = 12
        for _ in range(qd):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(min(an + ns + ar, 50)):
            _, off = _dns_name(data, off)
            if off + 10 > len(data):
                return ""
            typ, _, _, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if typ == 12:
                return clean_name(_dns_name(data, off)[0])
            off += rdlen
    except (ValueError, struct.error):
        pass
    return ""


NBNS_QUERY = (struct.pack(">HHHHHH", 0x4742, 0, 1, 0, 0, 0) +
              b"\x20" + b"CK" + b"AA" * 15 + b"\x00" + struct.pack(">HH", 0x21, 1))   # '*' düğüm durumu (NBSTAT)


def parse_nbns(data):
    """NetBIOS düğüm durumu cevabından bilgisayar adı (grup olmayan, son eki 0x00 olan ilk ad)."""
    try:
        if len(data) < 12 or not data[2] & 0x80:
            return ""
        _, off = _dns_name(data, 12)
        if off + 11 > len(data):
            return ""
        typ = struct.unpack(">H", data[off:off + 2])[0]
        if typ != 0x21:
            return ""
        off += 10
        count = data[off]
        off += 1
        for i in range(min(count, 40)):
            e = data[off + 18 * i:off + 18 * i + 18]
            if len(e) < 18:
                break
            group = e[16] & 0x80
            if e[15] == 0x00 and not group:
                return clean_name(e[:15].decode("latin-1").rstrip(" \x00"))
    except (ValueError, struct.error, IndexError):
        pass
    return ""


def device_name(ip, timeout=1.0, ask=None):
    """Cihazın kendi bildirdiği ad. -> (ad, kaynak 'mdns'|'netbios') ya da ('', '')"""
    ask = ask or _udp_ask
    if not _is_lan(ip):
        return "", ""
    n = parse_mdns(ask(ip, 5353, mdns_query(ip), timeout))
    if n:
        return n, "mdns"
    n = parse_nbns(ask(ip, 137, NBNS_QUERY, timeout))
    if n:
        return n, "netbios"
    return "", ""


def _is_lan(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and a.is_private and not a.is_loopback and not a.is_link_local


def ssdp_discover(timeout=2.5, sock_factory=None):
    """Yerel ağdaki internet ağ geçidi cihazlarını (UPnP IGD) bulur. -> [(cevap veren ip, LOCATION adresi)]"""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n"
           f"ST: {IGD_ST}\r\n\r\n").encode()
    s = (sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)))()
    found = {}
    try:
        s.settimeout(0.5)
        s.sendto(msg, SSDP_ADDR)
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            loc = ""
            for line in data.decode("utf-8", "replace").split("\r\n"):
                k, _, v = line.partition(":")
                if k.strip().lower() == "location":
                    loc = v.strip()
            if loc and _is_lan(ip):
                found.setdefault(ip, loc)
    finally:
        s.close()
    return list(found.items())


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def find_wan_control(xml_bytes, location):
    """Cihaz açıklamasından WAN bağlantı hizmetinin (serviceType, controlURL) değerini bulur."""
    root = ET.fromstring(xml_bytes)
    base = location
    for el in root.iter():
        if _local(el.tag) == "URLBase" and (el.text or "").strip():
            base = el.text.strip()
    for want in WAN_SERVICES:
        for svc in root.iter():
            if _local(svc.tag) != "service":
                continue
            st = ctl = ""
            for ch in svc:
                if _local(ch.tag) == "serviceType":
                    st = (ch.text or "").strip()
                elif _local(ch.tag) == "controlURL":
                    ctl = (ch.text or "").strip()
            if st == want and ctl:
                return st, urllib.parse.urljoin(base, ctl)
    return None, None


def parse_mapping(xml_bytes):
    """GetGenericPortMappingEntry yanıtı -> sözlük (alan adları New... öneki olmadan, küçük harf)."""
    root = ET.fromstring(xml_bytes)
    out = {}
    for el in root.iter():
        n = _local(el.tag)
        if n.startswith("New"):
            out[n[3:].lower()] = (el.text or "").strip()
    if not out.get("externalport"):
        return None
    return {"proto": out.get("protocol", "").upper(), "ext": int(out["externalport"]) if out["externalport"].isdigit() else 0,
            "client": out.get("internalclient", ""), "port": int(out["internalport"]) if out.get("internalport", "").isdigit() else 0,
            "desc": out.get("portmappingdescription", "")[:80], "enabled": out.get("enabled", "1") in ("1", "true"),
            "remote": out.get("remotehost", ""), "lease": int(out["leaseduration"]) if out.get("leaseduration", "").isdigit() else 0}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):          # yönlendirme izlenmez: ağdaki bir cihaz bizi başka bir adrese gönderemesin
        return None


def _lan_opener():
    """Yalnızca http konuşan, yönlendirme izlemeyen, sistem proxy'sini kullanmayan açıcı (yalnızca yerel ağdaki
    yönlendiriciyle konuşulur). build_opener file:// ve ftp:// işleyicilerini de eklerdi; ağdaki bir cihazın verdiği
    adres bunlara gidemesin."""
    od = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler({}), urllib.request.HTTPHandler(), _NoRedirect(),
              urllib.request.HTTPDefaultErrorHandler(), urllib.request.HTTPErrorProcessor()):
        od.add_handler(h)
    return od


_LAN_OPENER = _lan_opener()


def _http(url, data=None, headers=None, opener=None, timeout=5, limit=256 * 1024):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "Gozcu", **(headers or {})})
    try:
        with (opener or _LAN_OPENER.open)(req, timeout=timeout) as r:
            return r.read(limit)
    except urllib.error.HTTPError as e:
        return e.read(limit) if e.code == 500 else None       # SOAP hataları 500 ile gelir


def upnp_mappings(discover=ssdp_discover, opener=None, gateways=None):
    """-> {"router": ip, "mappings": [...], "error": ""}. Yalnızca yerel ağdaki yönlendiriciyle konuşur.
    `gateways`: varsayılan ağ geçitlerinin IP'leri. Verilirse yalnızca bunlardan gelen yanıt yönlendirici sayılır:
    SSDP aramasına ağdaki herhangi bir cihaz yanıt verebilir; ilk yanıt veren sahte bir cihaz yönlendirici sayılsaydı
    gerçek yönlendiricide yeni açılan bir port görünmez, uyarı çıkmazdı."""
    found = discover()
    if not found:
        return {"router": "", "mappings": [], "error": "UPnP'li yönlendirici bulunamadı (UPnP kapalı olabilir; bu iyi bir şeydir)"}
    if gateways is not None:
        gws = {str(g) for g in gateways if g}
        others = [ip for ip, _ in found if ip not in gws]
        found = [(ip, loc) for ip, loc in found if ip in gws]
        if not found:
            return {"router": "", "mappings": [], "error": "Varsayılan ağ geçidinden UPnP yanıtı gelmedi"
                    + (f" (yanıt veren başka cihaz: {', '.join(others[:3])})" if others else "")}
    errors = []
    for ip, loc in found:
        u = urllib.parse.urlparse(loc)
        if u.scheme != "http" or u.hostname != ip:       # yalnızca cevap veren cihazın kendi adresine git
            continue
        try:
            desc = _http(loc, opener=opener)
            st, ctl = find_wan_control(desc or b"", loc)
        except (ET.ParseError, OSError, ValueError) as e:
            errors.append(f"{ip}: {e}")
            continue
        cu = urllib.parse.urlparse(ctl or "")
        if not ctl or cu.scheme != "http" or cu.hostname != ip:
            continue
        maps = []
        for i in range(UPNP_MAX_ENTRIES):
            body = (f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                    f's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                    f'<u:GetGenericPortMappingEntry xmlns:u="{st}"><NewPortMappingIndex>{i}</NewPortMappingIndex>'
                    f'</u:GetGenericPortMappingEntry></s:Body></s:Envelope>').encode()
            try:
                resp = _http(ctl, data=body, opener=opener, headers={
                    "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{st}#GetGenericPortMappingEntry"'})
                m = parse_mapping(resp or b"")
            except (ET.ParseError, OSError, ValueError):
                m = None
            if not m:
                break
            maps.append(m)
        return {"router": ip, "mappings": maps, "error": ""}
    return {"router": found[0][0], "mappings": [], "error": "; ".join(errors) or "Yönlendirici port listesini paylaşmıyor"}


def mapping_key(m):
    return f'{m.get("proto")}|{m.get("ext")}|{m.get("client")}|{m.get("port")}'


# ---------------------------------------------------------------------------
# Elle tetiklenen tarama: alt ağdaki cihazları bulma, bir cihazın portları
# ---------------------------------------------------------------------------
LAN_PORTS = {
    21: ("FTP", "warn", "şifresiz dosya aktarımı"), 22: ("SSH", "", "uzaktan komut satırı"),
    23: ("Telnet", "bad", "şifresiz uzaktan erişim; IoT botnetlerinin bir numaralı hedefi"),
    2323: ("Telnet (alt.)", "bad", "IoT botnetlerinin taradığı ikinci Telnet portu"),
    53: ("DNS", "", ""), 80: ("Web paneli", "", "şifresiz web arayüzü"), 443: ("Web paneli (HTTPS)", "", ""),
    8080: ("Web (alt.)", "", ""), 8443: ("Web (alt., HTTPS)", "", ""),
    139: ("NetBIOS", "warn", "eski Windows paylaşımı"), 445: ("SMB dosya paylaşımı", "warn", "paylaşımlar ağdaki herkese açık olabilir"),
    554: ("RTSP (kamera akışı)", "warn", "kamera görüntüsü; parolasız bırakılmamalı"), 1883: ("MQTT", "warn", "akıllı ev mesajlaşması; çoğu zaman parolasızdır"),
    3389: ("Uzak Masaüstü", "warn", "parola denemelerine açık"), 5900: ("VNC", "bad", "ekran paylaşımı; zayıf ya da hiç parola olmayabilir"),
    515: ("Yazıcı (LPD)", "", ""), 631: ("Yazıcı (IPP)", "", ""), 9100: ("Yazıcı (doğrudan)", "", ""),
    5000: ("UPnP / NAS", "", ""), 5001: ("NAS (HTTPS)", "", ""), 8008: ("Chromecast", "", ""), 8009: ("Chromecast", "", ""),
    32400: ("Plex", "", ""), 62078: ("iPhone eşitleme", "", ""), 7547: ("TR-069 (yönetim)", "warn", "operatörün uzaktan yönetim portu; yerel ağdan da açık olmamalı"),
}
SWEEP_MAX_PREFIX = 22          # /22'den geniş alt ağlarda yalnızca kendi /24'ümüz taranır
OWN_CATS = ("Private", "DomainAuthenticated")


def scan_refusal(name, profile_of, trusted=lambda n: False):
    """Bu arayüzün ağında tarama yapılabilir mi? -> '' ya da neden olmadığı.
    İzin: Windows'un Özel / Etki alanı saydığı ağ ya da kullanıcının açıkça “Bu benim ağım” dediği ağ."""
    cat = profile_of(name) or ""
    if cat in OWN_CATS or trusted(name):
        return ""
    if cat == "Public":
        return (f"{name}: Windows bu ağı “Ortak” olarak işaretlemiş (kafe, otel gibi). Kendi ağınızsa Ağ sayfasında "
                f"ağ geçidinin yanındaki “Bu benim ağım” ile izin verin")
    return f"{name}: Windows bu ağı tanımlamamış; burada tarama yapılmaz"


def sweep_targets(ifaces, profile_of, trusted=lambda n: False):
    """Taranabilir alt ağlar. ifaces: [(arayüz adı, ip, maske)]; profile_of(ad) -> 'Public'|'Private'|'DomainAuthenticated'|''
    trusted(ad) -> kullanıcı bu ağı onayladı mı.  -> ([(arayüz, ip_network)], [neden atlandı])"""
    nets, skipped = [], []
    for name, ip, mask in ifaces:
        low = (name or "").lower()
        if any(v in low for v in VIRTUAL_NIC):
            continue
        try:
            iface = ipaddress.ip_interface(f"{ip}/{mask}")
        except ValueError:
            continue
        a = iface.ip
        if a.version != 4 or not a.is_private or a.is_loopback or a.is_link_local or a in ipaddress.ip_network("100.64.0.0/10"):
            continue
        why = scan_refusal(name, profile_of, trusted)
        if why:
            skipped.append(why)
            continue
        net = iface.network
        if net.prefixlen < SWEEP_MAX_PREFIX:
            net = ipaddress.ip_network(f"{a}/24", strict=False)
        if net.prefixlen > 30:
            continue
        nets.append((name, net))
    return nets, skipped


def _send_arp(ip):
    """Windows iphlpapi SendARP: yönetici gerektirmez, yalnızca aynı alt ağda çalışır. -> MAC ya da ''"""
    try:
        dest = struct.unpack("<I", socket.inet_aton(ip))[0]
        buf = (ctypes.c_ubyte * 8)()
        ln = ctypes.c_ulong(6)
        if ctypes.windll.iphlpapi.SendARP(dest, 0, buf, ctypes.byref(ln)) == 0 and ln.value == 6:
            return "-".join(f"{b:02X}" for b in buf[:6])
    except (OSError, AttributeError):
        pass
    return ""


def sweep(nets, arp=None, workers=64, progress=None):
    """Alt ağlardaki her adrese ARP isteği gönderir. -> [{"ip", "mac", "nic"}]"""
    arp = arp or _send_arp
    jobs = [(nic, str(h)) for nic, net in nets for h in net.hosts()]
    found, done = [], [0]
    lock = threading.Lock()

    def one(job):
        nic, ip = job
        mac = arp(ip)
        with lock:
            done[0] += 1
            if mac and is_unicast(mac):
                found.append({"ip": ip, "mac": norm_mac(mac), "nic": nic})
            if progress and done[0] % 16 == 0:
                progress(done[0], len(jobs))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(one, jobs))
    if progress:
        progress(len(jobs), len(jobs))
    return sorted(found, key=lambda d: ipaddress.ip_address(d["ip"]))


def port_allowed(ip, ifaces, profile_of, trusted=lambda n: False):
    """Bu adresin portlarına bakılabilir mi? -> '' ya da neden olmadığı.
    Yalnızca kendi yerel alt ağlarından birindeki (taramaya izin verilen) ya da Tailscale (100.64/10) adresleri."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "Geçersiz adres"
    if a.version != 4:
        return "Yalnızca IPv4 adresleri"
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if a in cgnat:
        # Tailscale adresi: yalnızca bu bilgisayarın kendisi de o aralıkta bir adrese sahipse (Tailscale kuruluysa).
        # Aksi hâlde 100.64/10 internet sağlayıcısının (CGNAT) başka müşterileridir.
        for _, lip, _m in ifaces:
            try:
                if ipaddress.ip_address(lip) in cgnat:
                    return ""
            except ValueError:
                continue
        return "Bu adres bilgisayarınızın bağlı olduğu yerel ağlardan birinde değil"
    if not a.is_private or a.is_loopback or a.is_link_local:
        return "Yalnızca yerel ağdaki cihazların portlarına bakılır; internetteki adresler taranmaz"
    for name, lip, mask in ifaces:
        try:
            net = ipaddress.ip_interface(f"{lip}/{mask}").network
        except ValueError:
            continue
        if a in net:
            return scan_refusal(name, profile_of, trusted)
    return "Bu adres bilgisayarınızın bağlı olduğu yerel ağlardan birinde değil"


def port_check(ip, ports=None, timeout=0.8, workers=32, connect=None):
    """TCP bağlantısı deneyerek açık portları bulur. -> [{"port", "name", "level", "why"}]"""
    ports = sorted(ports or LAN_PORTS)

    def default_connect(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False
    connect = connect or default_connect
    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(connect, ports))
    out = []
    for port, ok in zip(ports, res):
        if ok:
            name, lvl, why = LAN_PORTS.get(port, (str(port), "", ""))
            out.append({"port": port, "name": name, "level": lvl, "why": why})
    return out


# ---------------------------------------------------------------------------
# Wi-Fi güvenliği (wlanapi; dilden bağımsız)
# ---------------------------------------------------------------------------
AUTH = {1: "Açık (şifresiz)", 2: "Paylaşılan anahtar (WEP)", 3: "WPA-Kurumsal", 4: "WPA-Kişisel", 5: "WPA", 6: "WPA2-Kurumsal",
        7: "WPA2-Kişisel", 8: "WPA3-Kurumsal (192)", 9: "WPA3-Kişisel", 10: "Geliştirilmiş Açık (OWE)", 11: "WPA3-Kurumsal"}
CIPHER = {0: "yok", 1: "WEP-40", 2: "TKIP", 4: "AES (CCMP)", 5: "WEP-104", 6: "BIP", 8: "GCMP", 9: "GCMP-256", 0x100: "grup", 0x101: "WEP"}


def wifi_verdict(auth, cipher):
    """-> (düzey 'ok'|'warn'|'bad', açıklama)"""
    if cipher in (1, 5, 0x101) or auth == 2:
        return "bad", "WEP şifrelemesi dakikalar içinde kırılabilir; aynı ağdaki herkes trafiğinizi görebilir."
    if auth == 1 and cipher == 0:
        return "bad", "Ağ şifresiz: aynı ağdaki herkes şifrelenmemiş trafiğinizi görebilir. Hassas işler için VPN kullanın."
    if auth == 10:
        return "ok", "Şifresiz ağ ama bağlantı OWE ile şifreleniyor."
    if auth in (3, 4, 5) or cipher == 2:
        return "warn", "Eski WPA / TKIP kullanılıyor; yönlendiriciyi WPA2-AES ya da WPA3'e geçirin."
    if auth in (6, 7, 8, 9, 11):
        return "ok", "Güncel şifreleme."
    return "warn", "Şifreleme türü tanınamadı."


def wifi_status():
    """Bağlı Wi-Fi ağlarının güvenliği. -> [{"iface", "ssid", "auth", "cipher", "level", "why"}] (Wi-Fi yoksa [])"""
    import ctypes as C
    from ctypes import wintypes as W

    class SSID(C.Structure):
        _fields_ = [("len", W.ULONG), ("ssid", C.c_ubyte * 32)]

    class ASSOC(C.Structure):
        _fields_ = [("ssid", SSID), ("bss_type", C.c_int), ("bssid", C.c_ubyte * 6), ("phy", C.c_int), ("phy_index", W.ULONG),
                    ("quality", W.ULONG), ("rx", W.ULONG), ("tx", W.ULONG)]

    class SEC(C.Structure):
        _fields_ = [("enabled", W.BOOL), ("onex", W.BOOL), ("auth", C.c_int), ("cipher", C.c_int)]

    class CONN(C.Structure):
        _fields_ = [("state", C.c_int), ("mode", C.c_int), ("profile", C.c_wchar * 256), ("assoc", ASSOC), ("sec", SEC)]

    class GUID(C.Structure):
        _fields_ = [("a", W.DWORD), ("b", W.WORD), ("c", W.WORD), ("d", C.c_ubyte * 8)]

    class INFO(C.Structure):
        _fields_ = [("guid", GUID), ("desc", C.c_wchar * 256), ("state", C.c_int)]

    class LIST(C.Structure):
        _fields_ = [("n", W.DWORD), ("i", W.DWORD), ("items", INFO * 1)]

    try:
        wl = C.WinDLL("wlanapi")
    except OSError:
        return []
    h, ver = W.HANDLE(), W.DWORD()
    if wl.WlanOpenHandle(2, None, C.byref(ver), C.byref(h)) != 0:
        return []
    out = []
    try:
        plist = C.POINTER(LIST)()
        if wl.WlanEnumInterfaces(h, None, C.byref(plist)) != 0:
            return []
        try:
            n = plist.contents.n
            arr = C.cast(C.addressof(plist.contents.items), C.POINTER(INFO * n)).contents
            for info in arr:
                if info.state != 1:          # wlan_interface_state_connected
                    continue
                size, data, opt = W.DWORD(), C.c_void_p(), C.c_int()
                if wl.WlanQueryInterface(h, C.byref(info.guid), 7, None, C.byref(size), C.byref(data), C.byref(opt)) != 0:
                    continue
                try:
                    c = C.cast(data, C.POINTER(CONN)).contents
                    ssid = bytes(c.assoc.ssid.ssid[:min(32, c.assoc.ssid.len)]).decode("utf-8", "replace")
                    lvl, why = wifi_verdict(c.sec.auth, c.sec.cipher)
                    out.append({"iface": info.desc, "ssid": ssid, "auth": AUTH.get(c.sec.auth, str(c.sec.auth)),
                                "cipher": CIPHER.get(c.sec.cipher, str(c.sec.cipher)), "level": lvl, "why": why})
                finally:
                    wl.WlanFreeMemory(data)
        finally:
            wl.WlanFreeMemory(plist)
    finally:
        wl.WlanCloseHandle(h, None)
    return out

