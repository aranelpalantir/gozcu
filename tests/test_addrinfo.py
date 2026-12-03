"""Adres inceleme: hedef doğrulama, RDAP ve sertifika özetleri, sunucudaki yardımcılar (ağa çıkmadan)."""
import io
import json
import os
import time
import urllib.error

import pytest

import addrinfo
import sysdash


@pytest.mark.parametrize("raw,want", [
    ("8.8.8.8", ("ip", "8.8.8.8")), (" 2606:4700::1111 ", ("ip", "2606:4700::1111")), ("[::1]", ("ip", "::1")),
    ("fe80::1%12", ("ip", "fe80::1")), ("Ornek.COM.", ("domain", "ornek.com")),
    ("https://alt.ornek.com/yol?x=1", ("domain", "alt.ornek.com")),
    ("", (None, "")), ("localhost", (None, "")), ("ornek.com; rm -rf /", (None, "")), ("-n 99999 8.8.8.8", (None, "")),
    ("ornek.com & calc", (None, "")), ("$(whoami).ornek.com", (None, "")), ("a|b.com", (None, "")),
])
def test_parse_target_accepts_only_ip_or_domain(raw, want):
    assert addrinfo.parse_target(raw) == want


def test_is_internet():
    assert addrinfo.is_internet("8.8.8.8") and addrinfo.is_internet("2606:4700::1111")
    for ip in ("192.168.1.1", "10.0.0.1", "127.0.0.1", "100.100.1.1", "169.254.1.1", "::1", "224.0.0.1", "saçma"):
        assert not addrinfo.is_internet(ip), ip


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


DOMAIN_RDAP = {
    "ldhName": "ORNEK.COM", "status": ["client transfer prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "2026-11-25T10:00:00Z"},
               {"eventAction": "expiration", "eventDate": "2027-11-25T10:00:00Z"}, {"eventAction": "bozuk"}],
    "nameservers": [{"ldhName": "NS2.ORNEK.NET"}, {"ldhName": "ns1.ornek.net"}, "bozuk"],
    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Örnek Kayıt A.Ş."]]],
                  "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Kötüye Kullanım"]]]}]}],
}


def test_parse_rdap_domain_flags_young_registration():
    now = time.mktime((2026, 12, 2, 12, 0, 0, 0, 0, -1))
    r = addrinfo.parse_rdap("domain", DOMAIN_RDAP, now)
    assert r["name"] == "ornek.com" and r["registrar"] == "Örnek Kayıt A.Ş."
    assert r["created"].startswith("2026-11-25") and r["expires"].startswith("2027-11-25")
    assert r["nameservers"] == ["ns1.ornek.net", "ns2.ornek.net"]
    assert r["age_days"] in (6, 7) and r["young"] is True
    old = addrinfo.parse_rdap("domain", {**DOMAIN_RDAP, "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}]}, now)
    assert old["young"] is False and old["age_days"] > 5000
    assert addrinfo.parse_rdap("domain", {}, now)["age_days"] is None            # eksik yanıt çökmez


def test_parse_rdap_ip():
    r = addrinfo.parse_rdap("ip", {"name": "ORNEK-NET", "handle": "NET-203-0-113-0-1", "country": "TR",
                                   "startAddress": "203.0.113.0", "endAddress": "203.0.113.255",
                                   "entities": [{"roles": ["registrant"], "handle": "ORG-1",
                                                 "vcardArray": ["vcard", [["fn", {}, "text", "Örnek Ağ Ltd."]]]}]})
    assert r["name"] == "ORNEK-NET" and r["range"] == "203.0.113.0 – 203.0.113.255" and r["org"] == "Örnek Ağ Ltd." and r["country"] == "TR"


def test_rdap_request_and_errors():
    seen = {}

    def ok(req, timeout=0):
        seen["url"], seen["ua"] = req.full_url, req.get_header("User-agent")
        return _Resp(json.dumps(DOMAIN_RDAP).encode())

    assert addrinfo.rdap("domain", "ornek.com", opener=ok)["name"] == "ornek.com"
    assert seen == {"url": "https://rdap.org/domain/ornek.com", "ua": "Gozcu"}

    def not_found(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 404, "yok", {}, None)

    def no_net(req, timeout=0):
        raise urllib.error.URLError("ağ yok")

    for op in (not_found, no_net, lambda req, timeout=0: _Resp(b"<html>"), lambda req, timeout=0: _Resp(b"[]")):
        with pytest.raises(RuntimeError):
            addrinfo.rdap("domain", "ornek.com", opener=op)
    with pytest.raises(RuntimeError):                                             # yerel adres hiç sorulmaz
        addrinfo.rdap("ip", "192.168.1.1", opener=lambda *a, **k: (_ for _ in ()).throw(AssertionError("ağa çıkıldı")))


def test_describe_cert():
    now = time.mktime((2026, 12, 2, 12, 0, 0, 0, 0, -1))
    cert = {"subject": ((("commonName", "ornek.com"),), (("organizationName", "Örnek A.Ş."),)),
            "issuer": ((("organizationName", "Güvenilir CA"),), (("commonName", "CA R3"),)),
            "subjectAltName": (("DNS", "ornek.com"), ("DNS", "www.ornek.com"), ("email", "x@ornek.com")),
            "notBefore": "Nov 20 00:00:00 2026 GMT", "notAfter": "Dec 12 00:00:00 2026 GMT"}
    d = addrinfo.describe_cert(cert, now)
    assert d["subject"] == "ornek.com" and d["org"] == "Örnek A.Ş." and d["issuer"] == "Güvenilir CA · CA R3"
    assert d["names"] == ["ornek.com", "www.ornek.com"] and 8 <= d["days_left"] <= 10 and not d["self_signed"]
    own = addrinfo.describe_cert({"subject": ((("commonName", "kutu"),),), "issuer": ((("commonName", "kutu"),),)}, now)
    assert own["self_signed"] and own["days_left"] is None


def test_ping_and_trace_pass_target_as_single_argument():
    calls = []

    def runner(args, timeout):
        calls.append(args)
        return "çıktı"

    assert addrinfo.ping("8.8.8.8", runner) == "çıktı" and addrinfo.traceroute("ornek.com", runner) == "çıktı"
    assert calls[0][0].lower().endswith("ping.exe") and os.path.isabs(calls[0][0]) and calls[0][-1] == "8.8.8.8"
    assert calls[1][0].lower().endswith("tracert.exe") and os.path.isabs(calls[1][0]) and calls[1][-1] == "ornek.com"
    assert "system32" in calls[0][0].lower()          # tam yol: çalışma klasörüne bırakılan sahte ping.exe çalışmasın


def test_reputation_links_are_only_links():
    ip = addrinfo.reputation_links("ip", "8.8.8.8")
    dom = addrinfo.reputation_links("domain", "ornek.com")
    assert [x["name"] for x in ip] == ["VirusTotal", "AbuseIPDB"] and [x["name"] for x in dom] == ["VirusTotal", "urlscan.io"]
    assert all(x["url"].startswith("https://") for x in ip + dom) and "ip-address/8.8.8.8" in ip[0]["url"]


# ---- sunucudaki yardımcılar
def test_dns_result_parsing_and_rule_coverage():
    assert sysdash._dns_ips("93.184.216.34;::ffff:1.2.3.4;type: 5 alt.ornek.com;2606:2800::1;") == {"93.184.216.34", "1.2.3.4", "2606:2800::1"}
    assert sysdash._dns_ips("") == set() and sysdash._dns_ips(None) == set()
    assert sysdash._rule_covers("8.8.8.8", "8.8.8.8") and sysdash._rule_covers("10.0.0.0/8, 8.8.8.0/24", "8.8.8.8")
    assert sysdash._rule_covers("8.8.8.1-8.8.8.20", "8.8.8.8") and not sysdash._rule_covers("8.8.4.4", "8.8.8.8")
    assert not sysdash._rule_covers("Any", "8.8.8.8") and not sysdash._rule_covers("", "8.8.8.8")
    assert not sysdash._rule_covers("::1-::5", "8.8.8.8")


def test_lookup_endpoint_validates_target_and_tool(monkeypatch):
    def no(*a, **k):
        raise AssertionError("geçersiz istek için sorgu çalıştırıldı")

    for fn in ("rdap", "tls_cert", "ping", "traceroute"):
        monkeypatch.setattr(sysdash.addrinfo, fn, no)
    monkeypatch.setattr(sysdash, "_dns_records", no)
    assert sysdash.post_addr_lookup({"q": "ornek.com & calc", "tool": "ping"})["ok"] is False
    assert sysdash.post_addr_lookup({"q": "ornek.com", "tool": "portscan"})["ok"] is False
    assert sysdash.api_addr({"q": ["; drop"]})["ok"] is False
    monkeypatch.setattr(sysdash.addrinfo, "ping", lambda v: f"ping {v}")
    r = sysdash.post_addr_lookup({"q": "https://Ornek.com/x", "tool": "ping"})
    assert r == {"ok": True, "tool": "ping", "data": {"text": "ping ornek.com"}}
    monkeypatch.setattr(sysdash.addrinfo, "rdap", lambda k, v: (_ for _ in ()).throw(RuntimeError("Kayıt bulunamadı")))
    assert sysdash.post_addr_lookup({"q": "ornek.com", "tool": "rdap"}) == {"ok": False, "error": "Kayıt bulunamadı"}


def test_offline_summary_shape_without_network_monitoring(monkeypatch):
    monkeypatch.setattr(sysdash, "NETTRACE", None)
    monkeypatch.setattr(sysdash, "GEO", None)
    d = sysdash.api_addr({"q": ["192.168.1.1"]})
    assert d["ok"] and d["kind"] == "ip" and d["internet"] is False and d["etw"] is False
    assert d["ips"][0]["ip"] == "192.168.1.1" and d["ips"][0]["cls"] == "private"
    d = sysdash.api_addr({"q": ["ornek-test.example"]})
    assert d["ok"] and d["kind"] == "domain" and d["ips"] == [] and d["programs"] == [] and len(d["links"]) == 2


def test_host_matches_wildcards_one_level_only():
    assert addrinfo.host_matches("ornek.com", ["ornek.com"]) and addrinfo.host_matches("Alt.Ornek.com.", ["*.ornek.com"])
    assert not addrinfo.host_matches("a.b.ornek.com", ["*.ornek.com"]) and not addrinfo.host_matches("ornek.com", ["*.ornek.com"])
    assert not addrinfo.host_matches("kotuornek.com", ["ornek.com"]) and not addrinfo.host_matches("ornek.com", [])


def test_tls_cert_reports_why_a_certificate_is_bad(monkeypatch):
    now = time.mktime((2026, 12, 2, 12, 0, 0, 0, 0, -1))
    good = {"subject": ((("commonName", "ornek.com"),),), "issuer": ((("organizationName", "Güvenilir CA"),),),
            "subjectAltName": (("DNS", "ornek.com"), ("DNS", "*.ornek.com")),
            "notBefore": "Nov 1 00:00:00 2026 GMT", "notAfter": "Mar 1 00:00:00 2027 GMT"}

    class Sock:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getpeercert(self, binary_form=False):
            return b"der"

        def version(self):
            return "TLSv1.3"

    class Ctx:
        check_hostname, verify_mode = True, None

        def wrap_socket(self, sock, server_hostname=None):
            return Sock()

    monkeypatch.setattr(addrinfo.socket, "create_connection", lambda *a, **k: Sock())
    monkeypatch.setattr(addrinfo.ssl, "create_default_context", lambda: Ctx())
    cert = dict(good)
    monkeypatch.setattr(addrinfo, "_decode_der", lambda der: cert)
    trusted, untrusted = (lambda der: (True, "")), (lambda der: (False, "kök sertifika güvenilir değil"))

    r = addrinfo.tls_cert("domain", "www.ornek.com", verify_chain=trusted, now=now)
    assert r["valid"] and r["error"] == "" and r["chain"] == "güvenilir" and r["tls"] == "TLSv1.3"
    r = addrinfo.tls_cert("domain", "baska.example", verify_chain=trusted, now=now)
    assert not r["valid"] and "bu alan adı için verilmemiş" in r["error"]
    r = addrinfo.tls_cert("domain", "ornek.com", verify_chain=untrusted, now=now)
    assert not r["valid"] and "kök sertifika güvenilir değil" in r["error"]
    cert["notAfter"] = "Nov 20 00:00:00 2026 GMT"
    assert "süresi dolmuş" in addrinfo.tls_cert("domain", "ornek.com", verify_chain=trusted, now=now)["error"]
    cert.update(notAfter=good["notAfter"], issuer=good["subject"])
    r = addrinfo.tls_cert("domain", "ornek.com", verify_chain=untrusted, now=now)
    assert r["error"] == "kendinden imzalı" and r["self_signed"]                 # zincir ayrıca sorulmaz
    cert.update(issuer=good["issuer"])
    r = addrinfo.tls_cert("ip", "8.8.8.8", verify_chain=lambda der: 1 / 0, now=now)
    assert r["valid"] and r["chain"].startswith("denetlenemedi")                 # doğrulayıcı çökerse "geçersiz" denmez
