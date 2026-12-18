"""Yerel ağ: MAC / üretici, envanter, ağ geçidi taklidi, UPnP ayrıştırma, tarama sınırları, port denetimi, Wi-Fi."""
import io
import ipaddress
import json

import pytest

import lanwatch as L

GW = "192.168.1.1"
ROUTER, ATTACKER = "A0-B1-C2-D3-E4-F5", "10-20-30-40-50-60"


# ---- MAC ve üretici
def test_mac_helpers():
    assert L.norm_mac("a0:b1:c2:d3:e4:f5") == ROUTER and L.norm_mac("a0b1.c2d3.e4f5") == ROUTER and L.norm_mac("xyz") == ""
    assert L.is_random_mac("DA-A1-19-00-00-01") and not L.is_random_mac(ROUTER)
    assert L.is_unicast(ROUTER) and not L.is_unicast("01-00-5E-00-00-FB") and not L.is_unicast("FF-FF-FF-FF-FF-FF")


OUI_CSV = ('Registry,Assignment,Organization Name,Organization Address\n'
           'MA-L,A0B1C2,"Örnek  Ağ   Cihazları",Adres\nMA-L,B827EB,Raspberry Pi Foundation,x\nMA-M,ABCDEF1,Kısa,x\nbozuk satır\n')


def test_oui_parse_and_lookup(tmp_path):
    assert L.parse_oui_csv(io.StringIO(OUI_CSV)) == {"A0B1C2": "Örnek Ağ Cihazları", "B827EB": "Raspberry Pi Foundation"}
    o = L.Oui([str(tmp_path / "yok"), str(tmp_path)])
    assert not o.load() and o.vendor(ROUTER) == ""
    (tmp_path / L.OUI_FILE).write_text(OUI_CSV, encoding="utf-8")
    assert o.load() and o.vendor("a0:b1:c2:00:00:01") == "Örnek Ağ Cihazları"
    assert o.vendor("DA-A1-19-00-00-01") == "" and o.vendor("zz") == ""          # rastgele MAC'in üreticisi olmaz


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_oui_download(tmp_path):
    big = OUI_CSV + "".join(f"MA-L,{i:06X},Firma {i},x\n" for i in range(2000))
    seen = {}

    def ok(req, timeout=0):
        seen["url"] = req.full_url
        return _Resp(big.encode())
    assert L.download_oui(str(tmp_path), opener=ok) > 2000 and seen["url"] == L.OUI_URL
    with pytest.raises(RuntimeError):                                    # hata sayfası listeye benzemez
        L.download_oui(str(tmp_path / "b"), opener=lambda req, timeout=0: _Resp(b"<html>hata</html>"))
    assert not (tmp_path / "b" / L.OUI_FILE).exists()


# ---- envanter
def test_inventory_persists_and_reports_only_new(tmp_path):
    p = str(tmp_path / "lan.json")
    inv = L.Inventory(p, clock=lambda: 100.0)
    seen = [{"mac": ROUTER, "ip": GW, "nic": "Wi-Fi"}, {"mac": "01-00-5E-00-00-FB", "ip": "224.0.0.251"},
            {"mac": "b8:27:eb:11:22:33", "ip": "192.168.1.20"}, {"mac": "", "ip": "192.168.1.30"}]
    assert sorted(inv.observe(seen)) == [ROUTER, "B8-27-EB-11-22-33"]
    assert inv.observe(seen) == []
    assert inv.observe([{"mac": "B8-27-EB-11-22-33", "ip": "192.168.1.21"}]) == []          # yeni IP, aynı cihaz
    assert inv.devices["B8-27-EB-11-22-33"]["ips"] == ["192.168.1.20", "192.168.1.21"]
    assert inv.set_meta("b8:27:eb:11:22:33", label="  Isı   sensörü ", known=True) and not inv.set_meta("00-00-00-00-00-01", "x")
    inv.save()
    again = L.Inventory(p)
    d = again.devices["B8-27-EB-11-22-33"]
    assert d["label"] == "Isı sensörü" and d["known"] and d["first"] == 100.0
    assert again.forget("B8-27-EB-11-22-33") and not again.forget("B8-27-EB-11-22-33")
    assert "B8-27-EB-11-22-33" not in L.Inventory(p).devices


def test_inventory_survives_corrupt_file(tmp_path):
    p = tmp_path / "lan.json"
    p.write_text("{bozuk", encoding="utf-8")
    assert L.Inventory(str(p)).devices == {}


# ---- ağ geçidi taklidi
def arp(*rows):
    return [{"ip": ip, "mac": mac, "nic": "Wi-Fi"} for ip, mac in rows]


def test_gateway_mac_change_raises_high_alert_once(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"))
    gws = [{"ip": GW, "nic": "Wi-Fi"}]
    net = lambda nic: "Ev ağı"   # noqa: E731
    assert L.check_gateways(inv, gws, arp((GW, ROUTER)), net) == []                  # ilk görülme: referans
    assert L.check_gateways(inv, gws, arp((GW, ROUTER)), net) == []
    out = L.check_gateways(inv, gws, arp((GW, ATTACKER), ("192.168.1.66", ATTACKER)), net)
    assert {lvl for _, lvl, _, _ in out} == {"high", "warn"}
    hi = [m for _, lvl, m, _ in out if lvl == "high"][0]
    assert ROUTER in hi and ATTACKER in hi and "Ev ağı" in hi
    again = L.check_gateways(inv, gws, arp((GW, ATTACKER)), net)
    assert [lvl for _, lvl, _, _ in again] == []                                         # süren durum her turda yeniden uyarılmaz
    assert L.Inventory(inv.path).gateways["Ev ağı|192.168.1.1"] == [ROUTER, ATTACKER]  # geçmiş diske yazıldı
    assert L.check_gateways(inv, gws, arp((GW, ROUTER)), net) == []                   # asıl yönlendiriciye dönüş: uyarı yok
    back = L.check_gateways(inv, gws, arp((GW, ATTACKER)), net)                      # aynı saldırgan geri geldi: yine uyarı
    assert [lvl for _, lvl, _, _ in back] == ["high"] and f"{ROUTER} → {ATTACKER}" in back[0][2]
    assert inv.gateways["Ev ağı|192.168.1.1"][0] == ROUTER


def test_two_gateways_are_judged_separately(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"))
    gws = [{"ip": GW, "nic": "Wi-Fi"}, {"ip": "10.0.0.1", "nic": "Ethernet"}]
    rows = [{"ip": GW, "mac": ROUTER, "nic": "Wi-Fi"}, {"ip": "10.0.0.1", "mac": "C0-C1-C2-C3-C4-C5", "nic": "Ethernet"}]
    names = {"Wi-Fi": "Ev", "Ethernet": "Kablo"}.get
    assert L.check_gateways(inv, gws, rows, names) == []
    rows[0]["mac"] = ATTACKER                                                          # yalnızca Wi-Fi'daki değişti
    out = L.check_gateways(inv, gws, rows, names)
    assert len(out) == 1 and "Ev" in out[0][2] and "10.0.0.1" not in out[0][2]


def test_same_gateway_ip_on_another_network_is_not_a_change(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"))
    gws = [{"ip": GW, "nic": "Wi-Fi"}]
    L.check_gateways(inv, gws, arp((GW, ROUTER)), lambda nic: "Ev ağı")
    assert L.check_gateways(inv, gws, arp((GW, ATTACKER)), lambda nic: "İş yeri") == []    # başka ağ, başka yönlendirici
    assert L.check_gateways(inv, gws, [], lambda nic: "Ev ağı") == []                       # ARP kaydı yoksa karar yok


# ---- UPnP
DESC = b"""<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device><deviceList><device>
<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></deviceList></device></root>"""


def mapping_xml(i):
    return f"""<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>{3074 + i}</NewExternalPort><NewProtocol>udp</NewProtocol>
<NewInternalPort>3074</NewInternalPort><NewInternalClient>192.168.1.{20 + i}</NewInternalClient><NewEnabled>1</NewEnabled>
<NewPortMappingDescription>Oyun {i}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>""".encode()


FAULT = b"""<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>
<detail><UPnPError><errorCode>713</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"""


def test_find_control_and_parse_mapping():
    st, ctl = L.find_wan_control(DESC, "http://192.168.1.1:5000/rootDesc.xml")
    assert st.endswith("WANIPConnection:1") and ctl == "http://192.168.1.1:5000/ctl/IPConn"
    m = L.parse_mapping(mapping_xml(0))
    assert m == {"proto": "UDP", "ext": 3074, "client": "192.168.1.20", "port": 3074, "desc": "Oyun 0", "enabled": True,
                 "remote": "", "lease": 0}
    assert L.parse_mapping(FAULT) is None


def test_upnp_mappings_reads_all_entries_and_stays_on_the_router():
    calls = []

    def opener(req, timeout=0):
        calls.append(req.full_url)
        assert req.full_url.startswith("http://192.168.1.1:5000/")
        if req.full_url.endswith("rootDesc.xml"):
            return _Resp(DESC)
        i = int(req.data.decode().split("<NewPortMappingIndex>")[1].split("<")[0])
        return _Resp(mapping_xml(i) if i < 3 else FAULT)

    r = L.upnp_mappings(discover=lambda: [("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")], opener=opener)
    assert r["router"] == "192.168.1.1" and r["error"] == "" and [m["ext"] for m in r["mappings"]] == [3074, 3075, 3076]
    assert L.mapping_key(r["mappings"][0]) == "UDP|3074|192.168.1.20|3074"

    def never(req, timeout=0):
        raise AssertionError("yönlendirici dışındaki adrese gidildi")
    for loc in ("http://8.8.8.8/x.xml", "http://192.168.1.99/x.xml", "file:///C:/x.xml"):     # başka yere yönlendirme
        r = L.upnp_mappings(discover=lambda loc=loc: [("192.168.1.1", loc)], opener=never)
        assert r["mappings"] == []
    assert "bulunamadı" in L.upnp_mappings(discover=lambda: [], opener=never)["error"]


def test_upnp_router_must_be_the_default_gateway():
    seen = []

    def opener(req, timeout=0):
        seen.append(req.full_url)
        if req.full_url.endswith("rootDesc.xml"):
            return _Resp(DESC.replace(b"192.168.1.1:5000", req.full_url.split("/")[2].encode()))
        i = int(req.data.decode().split("<NewPortMappingIndex>")[1].split("<")[0])
        return _Resp(mapping_xml(i) if i < 1 else FAULT)
    fake = ("192.168.1.50", "http://192.168.1.50:5000/rootDesc.xml")         # ilk yanıt veren sahte cihaz
    real = ("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")
    r = L.upnp_mappings(discover=lambda: [fake, real], opener=opener, gateways=["192.168.1.1"])
    assert r["router"] == "192.168.1.1" and len(r["mappings"]) == 1
    assert not any("192.168.1.50" in u for u in seen)                        # sahte cihaza hiç gidilmez
    r = L.upnp_mappings(discover=lambda: [fake], opener=opener, gateways=["192.168.1.1"])
    assert r["router"] == "" and r["mappings"] == [] and "192.168.1.50" in r["error"]


def test_lan_opener_speaks_only_http():
    handlers = {type(h).__name__ for h in L._LAN_OPENER.handlers}
    assert "HTTPHandler" in handlers and not handlers & {"FileHandler", "FTPHandler", "DataHandler", "HTTPSHandler"}


def test_ssdp_discover_ignores_non_lan_and_parses_location():
    class Sock:
        def __init__(self):
            self.replies = [(b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\nST: x\r\n\r\n", ("192.168.1.1", 1900)),
                            (b"HTTP/1.1 200 OK\r\nLocation: http://8.8.8.8/x\r\n\r\n", ("8.8.8.8", 1900))]

        def settimeout(self, t):
            pass

        def sendto(self, data, addr):
            assert addr == L.SSDP_ADDR and b"M-SEARCH" in data

        def recvfrom(self, n):
            if self.replies:
                return self.replies.pop(0)
            raise OSError("bitti")

        def close(self):
            pass
    assert L.ssdp_discover(timeout=1, sock_factory=Sock) == [("192.168.1.1", "http://192.168.1.1:5000/rootDesc.xml")]


# ---- tarama ve port denetimi sınırları
IFACES = [("Wi-Fi", "192.168.1.50", "255.255.255.0"), ("Kafe", "10.0.0.7", "255.255.255.0"),
          ("vEthernet (WSL)", "172.20.0.1", "255.255.240.0"), ("Tailscale", "100.101.102.103", "255.192.0.0"),
          ("Ofis", "10.20.0.5", "255.255.0.0"), ("Genel IP", "8.8.8.8", "255.255.255.0")]
PROF = {"Wi-Fi": "Private", "Kafe": "Public", "Ofis": "DomainAuthenticated"}.get


def test_sweep_targets_only_own_private_non_public_networks():
    nets, skipped = L.sweep_targets(IFACES, lambda n: PROF(n, ""))
    assert [(n, str(net)) for n, net in nets] == [("Wi-Fi", "192.168.1.0/24"), ("Ofis", "10.20.0.0/24")]   # /16 -> kendi /24'ü
    assert len(skipped) == 1 and "Kafe" in skipped[0] and "Ortak" in skipped[0]


def test_sweep_collects_unicast_answers_only():
    nets = [("Wi-Fi", ipaddress.ip_network("192.168.1.0/29"))]
    answers = {"192.168.1.1": ROUTER, "192.168.1.3": "01-00-5E-00-00-01", "192.168.1.5": "b8:27:eb:00:00:05"}
    prog = []
    found = L.sweep(nets, arp=lambda ip: answers.get(ip, ""), workers=4, progress=lambda d, t: prog.append((d, t)))
    assert found == [{"ip": "192.168.1.1", "mac": ROUTER, "nic": "Wi-Fi"}, {"ip": "192.168.1.5", "mac": "B8-27-EB-00-00-05", "nic": "Wi-Fi"}]
    assert prog[-1] == (6, 6)


@pytest.mark.parametrize("ip,ok", [
    ("192.168.1.20", True), ("100.90.1.2", True), ("10.20.30.40", True),
    ("10.0.0.9", False), ("8.8.8.8", False), ("172.16.5.5", False), ("127.0.0.1", False), ("fe80::1", False), ("saçma", False),
])
def test_port_check_allowed_only_on_own_lan(ip, ok):
    assert (L.port_allowed(ip, IFACES, lambda n: PROF(n, "")) == "") is ok


def test_port_check_reports_open_ports_with_risk():
    res = L.port_check("192.168.1.20", ports=[23, 80, 445, 9999], connect=lambda p: p in (23, 80, 9999))
    assert [(r["port"], r["level"]) for r in res] == [(23, "bad"), (80, ""), (9999, "")]
    assert res[0]["name"] == "Telnet" and res[2]["name"] == "9999"


# ---- Wi-Fi
@pytest.mark.parametrize("auth,cipher,level", [
    (1, 0, "bad"), (2, 1, "bad"), (1, 0x101, "bad"), (10, 4, "ok"), (4, 2, "warn"), (7, 2, "warn"),
    (7, 4, "ok"), (9, 4, "ok"), (6, 4, "ok"), (99, 4, "warn"),
])
def test_wifi_verdict(auth, cipher, level):
    assert L.wifi_verdict(auth, cipher)[0] == level


def test_wifi_status_never_raises():
    assert isinstance(L.wifi_status(), list)            # Wi-Fi'sız makinede (CI) boş liste


def test_lan_alert_categories_are_in_daily_summary():
    import summary
    cats = dict(summary.CHANGES)
    assert "arp" in cats and "upnp" in cats and "lan" in cats
    assert json.dumps(cats, ensure_ascii=False)


def test_unidentified_networks_are_refused_and_user_trust_allows_public():
    ifaces = [("Ev", "192.168.1.50", "255.255.255.0"), ("Tanımsız", "10.9.9.9", "255.255.255.0")]
    cats = {"Ev": "Public"}.get
    nets, skipped = L.sweep_targets(ifaces, lambda n: cats(n, ""))
    assert nets == [] and len(skipped) == 2 and "Bu benim ağım" in skipped[0] and "tanımlamamış" in skipped[1]
    nets, _ = L.sweep_targets(ifaces, lambda n: cats(n, ""), trusted=lambda n: n == "Ev")
    assert [n for n, _ in nets] == ["Ev"]
    assert L.port_allowed("192.168.1.20", ifaces, lambda n: cats(n, "")) != ""
    assert L.port_allowed("192.168.1.20", ifaces, lambda n: cats(n, ""), trusted=lambda n: n == "Ev") == ""
    assert L.port_allowed("10.9.9.1", ifaces, lambda n: cats(n, ""), trusted=lambda n: n == "Ev") != ""


def test_trusted_networks_persist(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"))
    inv.set_trust("Ev ağı|A0-B1-C2-D3-E4-F5", True)
    assert "Ev ağı|A0-B1-C2-D3-E4-F5" in L.Inventory(inv.path).trusted
    inv.set_trust("Ev ağı|A0-B1-C2-D3-E4-F5", False)
    assert L.Inventory(inv.path).trusted == set()


def test_hotspot_with_random_mac_is_only_a_warning_and_existing_duplicates_are_baseline(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"))
    gws = [{"ip": GW, "nic": "Wi-Fi"}]
    net = lambda nic: "Telefon"   # noqa: E731
    # tekrarlayıcı: ağ ilk görüldüğünde ağ geçidinin MAC'i başka adreste de var -> referans, uyarı yok
    assert L.check_gateways(inv, gws, arp((GW, "DA-A1-19-00-00-01"), ("192.168.1.2", "DA-A1-19-00-00-01")), net) == []
    assert L.check_gateways(inv, gws, arp((GW, "DA-A1-19-00-00-01"), ("192.168.1.2", "DA-A1-19-00-00-01")), net) == []
    # sonradan beliren yeni kopya uyarılır, bir kez
    out = L.check_gateways(inv, gws, arp((GW, "DA-A1-19-00-00-01"), ("192.168.1.77", "DA-A1-19-00-00-01")), net)
    assert [(k[1], lvl, ip) for k, lvl, _, ip in out] == [("gwdup", "warn", GW)]
    assert L.check_gateways(inv, gws, arp((GW, "DA-A1-19-00-00-01"), ("192.168.1.77", "DA-A1-19-00-00-01")), net) == []
    # telefon erişim noktası yeni rastgele MAC ile geldi: yüksek öncelik değil
    out = L.check_gateways(inv, gws, arp((GW, "DA-A1-19-00-00-02")), net)
    assert [(k[1], lvl) for k, lvl, _, _ in out] == [("gwmac", "warn")] and "internet paylaşımı" in out[0][2]


def test_net_first_is_remembered(tmp_path):
    inv = L.Inventory(str(tmp_path / "lan.json"), clock=lambda: 500.0)
    assert inv.net_first("Ev|AA") == 500.0 and inv.net_first("Ev|AA", 900.0) == 500.0
    inv.save()
    assert L.Inventory(inv.path).net_first("Ev|AA", 999.0) == 500.0


def test_cgnat_port_check_needs_a_local_tailscale_address():
    no_ts = [("Wi-Fi", "192.168.1.5", "255.255.255.0")]
    assert L.port_allowed("100.64.0.1", no_ts, lambda n: "Private") != ""          # ISS'nin CGNAT aralığı: başkasının cihazı
    assert L.port_allowed("100.64.0.1", no_ts + [("Tailscale", "100.101.1.1", "255.192.0.0")], lambda n: "Private") == ""


# ---- cihazın ağdaki adı (mDNS / NetBIOS)
import struct as _st


def _mdns_answer(ip, name):
    q = L.mdns_query(ip)
    hdr = _st.pack(">HHHHHH", 0, 0x8400, 1, 1, 0, 0)
    target = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    rr = b"\xc0\x0c" + _st.pack(">HHIH", 12, 1, 120, len(target)) + target     # sorudaki ada sıkıştırma işaretçisi
    return hdr + q[12:] + rr


def _nbns_answer(names):
    body = bytes([len(names)]) + b"".join(n.ljust(15).encode("latin-1") + bytes([suf]) + _st.pack(">H", fl)
                                          for n, suf, fl in names) + b"\x00" * 46
    return (_st.pack(">HHHHHH", 0x4742, 0x8400, 0, 1, 0, 0) + L.NBNS_QUERY[12:12 + 34] +
            _st.pack(">HHIH", 0x21, 1, 0, len(body)) + body)


def test_mdns_query_and_parse():
    q = L.mdns_query("192.168.1.20")
    assert b"\x0220\x011\x03168\x03192\x07in-addr\x04arpa\x00" in q and q.endswith(_st.pack(">HH", 12, 1))
    assert L.parse_mdns(_mdns_answer("192.168.1.20", "Salon-TV.local")) == "Salon-TV"
    assert L.parse_mdns(L.mdns_query("192.168.1.20")) == ""          # soru, cevap değil
    assert L.parse_mdns(b"\x00" * 5) == ""


def test_nbns_picks_unique_workstation_name():
    pkt = _nbns_answer([("CALISMA", 0x00, 0x8400), ("MASAUSTU-1", 0x00, 0x0400), ("MASAUSTU-1", 0x20, 0x0400)])
    assert L.parse_nbns(pkt) == "MASAUSTU-1"                         # grup adı (CALISMA) atlanır
    assert L.parse_nbns(pkt[:60]) == ""


def test_dns_name_rejects_pointer_loop_and_truncation():
    with pytest.raises(ValueError):
        L._dns_name(b"\x00" * 12 + b"\xc0\x0c", 12)
    with pytest.raises(ValueError):
        L._dns_name(b"\x05ab", 0)
    assert L.parse_mdns(_st.pack(">HHHHHH", 0, 0x8400, 1, 0, 0, 0) + b"\xc0\x0c") == ""


def test_clean_name():
    assert L.clean_name("yazici\x07.local.") == "yazici"
    assert L.clean_name("  a   b ") == "a b"
    assert L.clean_name("x" * 100) == "x" * L.NAME_MAX
    assert L.clean_name("localhost") == "" and L.clean_name(None) == ""


def test_device_name_tries_mdns_then_netbios_and_only_on_lan():
    asked = []

    def ask(ip, port, payload, timeout):
        asked.append((ip, port))
        return _nbns_answer([("NAS", 0x00, 0x0400)]) if port == 137 else b""
    assert L.device_name("192.168.1.30", ask=ask) == ("NAS", "netbios")
    assert asked == [("192.168.1.30", 5353), ("192.168.1.30", 137)]
    asked.clear()
    assert L.device_name("8.8.8.8", ask=ask) == ("", "") and asked == []


def test_inventory_name_cache(tmp_path):
    t = [1000.0]
    inv = L.Inventory(str(tmp_path / "lan.json"), clock=lambda: t[0])
    inv.observe([{"mac": "AA-BB-CC-00-11-22", "ip": "192.168.1.30", "nic": "Wi-Fi"}])
    assert inv.name_due("AA-BB-CC-00-11-22")
    inv.set_name("AA-BB-CC-00-11-22", "", "")
    t[0] += 1800
    assert not inv.name_due("AA-BB-CC-00-11-22")                     # bulunamadı: 1 saat bekle
    t[0] += 1900
    inv.set_name("AA-BB-CC-00-11-22", "NAS", "netbios")
    inv.set_name("AA-BB-CC-00-11-22", "", "")                       # boş sonuç bilinen adı silmez
    inv.save()
    d = L.Inventory(str(tmp_path / "lan.json")).devices["AA-BB-CC-00-11-22"]
    assert (d["name"], d["name_src"]) == ("NAS", "netbios")
    t[0] += 3700
    assert not inv.name_due("AA-BB-CC-00-11-22")                     # bulundu: 6 saat geçerli


def test_lan_names_only_on_own_network(tmp_path, monkeypatch):
    import sysdash
    inv = L.Inventory(str(tmp_path / "lan.json"))
    inv.observe([{"mac": "AA-BB-CC-00-11-22", "ip": "192.168.1.30", "nic": "Wi-Fi"},
                 {"mac": "AA-BB-CC-00-11-33", "ip": "10.0.0.5", "nic": "Otel"}])
    asked = []
    monkeypatch.setattr(sysdash, "LANINV", inv)
    monkeypatch.setattr(sysdash, "_own_macs", lambda: set())
    monkeypatch.setattr(sysdash, "_net_key", lambda nic, fresh=True: "")
    monkeypatch.setattr(sysdash.lanwatch, "device_name", lambda ip: asked.append(ip) or ("Salon-TV", "mdns"))
    nb = [{"mac": "AA-BB-CC-00-11-22", "ip": "192.168.1.30", "nic": "Wi-Fi", "state": "Reachable"},
          {"mac": "AA-BB-CC-00-11-33", "ip": "10.0.0.5", "nic": "Otel", "state": "Reachable"}]
    sysdash._lan_names_start(nb, {"Wi-Fi": "Private", "Otel": "Public"})
    for _ in range(100):
        if not sysdash._lan_names_busy.is_set():
            break
        __import__("time").sleep(0.02)
    assert asked == ["192.168.1.30"]                                  # Ortak ağdaki cihaza sorgu gitmez
    assert inv.devices["AA-BB-CC-00-11-22"]["name"] == "Salon-TV"
    assert "name" not in inv.devices["AA-BB-CC-00-11-33"]
