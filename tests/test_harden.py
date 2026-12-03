"""Tek tıkla sertleştirme: plan, uygulama ve geri alma mantığı (sahte arka uçla)."""
import harden


class Fake:
    def __init__(self, reg=None, fw=None):
        self.reg = dict(reg or {})
        self.fw = {k: dict(v) for k, v in (fw or {}).items()}
        self.calls = []

    def read_reg(self, hive, key, name):
        return self.reg.get((hive, key, name))

    def write_reg(self, hive, key, name, value, typ):
        self.reg[(hive, key, name)] = (value, typ)

    def delete_reg(self, hive, key, name):
        self.reg.pop((hive, key, name), None)

    def get_fw(self, p):
        return dict(self.fw[p])

    def set_fw(self, p, **kw):
        self.calls.append((p, kw))
        for k, v in kw.items():
            if k == "max":
                if v:
                    self.fw[p]["logMax"] = str(v)
            else:
                self.fw[p][k] = "True" if v else "False"


def prof(name, en="True", lb="False", la="False"):
    return {"name": name, "enabled": en, "logBlocked": lb, "logAllowed": la}


def test_plans_only_when_needed():
    ok = {"profs": [prof("Domain"), prof("Public", lb="True")], "rdp": 1, "nla": 1, "smb1": None, "smb1drv": 4,
          "proxy_enable": 0, "proxy_server": "", "pac": ""}
    for fid in harden.FIXABLE:
        assert harden.build_plan(fid, ok) is None
    assert harden.build_plan("bilinmeyen", ok) is None


def test_fw_plan_lists_only_off_profiles():
    st = {"profs": [prof("Domain", "False"), prof("Private"), prof("Public", "False")]}
    p = harden.build_plan("fw", st)
    assert [o["profile"] for o in p["ops"]] == ["Domain", "Public"]
    assert "Etki alanı" in p["text"] and "Genel" in p["text"] and "Özel" not in p["text"]
    # tanınmayan profil adı işleme girmez (betiğe dışarıdan gelen bir ad geçmesin)
    assert harden.build_plan("fw", {"profs": [prof("x; calc", "False")]}) is None


def test_rdp_only_when_open_and_nla_off():
    assert harden.build_plan("rdp", {"rdp": 0, "nla": 0})["ops"][0]["value"] == 1
    assert harden.build_plan("rdp", {"rdp": 0, "nla": 1}) is None
    assert harden.build_plan("rdp", {"rdp": 1, "nla": 0}) is None


def test_apply_and_undo_registry_roundtrip():
    f = Fake(reg={("HKLM", harden.SMB_KEY, "SMB1"): (1, "dword"), ("HKLM", harden.SMB_DRV_KEY, "Start"): (3, "dword")})
    plan = harden.build_plan("smb1", {"smb1": 1, "smb1drv": 3})
    undo = harden.apply_ops(plan["ops"], f)
    assert f.reg[("HKLM", harden.SMB_KEY, "SMB1")][0] == 0 and f.reg[("HKLM", harden.SMB_DRV_KEY, "Start")][0] == 4
    assert harden.valid_ops(undo)
    harden.apply_ops(undo, f)
    assert f.reg[("HKLM", harden.SMB_KEY, "SMB1")] == (1, "dword") and f.reg[("HKLM", harden.SMB_DRV_KEY, "Start")] == (3, "dword")


def test_proxy_removes_pac_and_undo_restores_it():
    key = harden.INET_KEY
    f = Fake(reg={("HKCU", key, "ProxyEnable"): (1, "dword"), ("HKCU", key, "AutoConfigURL"): ("http://x/p.pac", "sz")})
    plan = harden.build_plan("proxy", {"proxy_enable": 1, "proxy_server": "10.0.0.1:8080", "pac": "http://x/p.pac"})
    assert "10.0.0.1:8080" in plan["text"] and "p.pac" in plan["text"]
    undo = harden.apply_ops(plan["ops"], f)
    assert f.reg[("HKCU", key, "ProxyEnable")][0] == 0 and ("HKCU", key, "AutoConfigURL") not in f.reg
    harden.apply_ops(undo, f)
    assert f.reg[("HKCU", key, "AutoConfigURL")] == ("http://x/p.pac", "sz") and f.reg[("HKCU", key, "ProxyEnable")][0] == 1


def test_value_that_did_not_exist_is_deleted_on_undo():
    f = Fake()
    undo = harden.apply_ops([{"kind": "reg", "hive": "HKLM", "key": harden.SMB_KEY, "name": "SMB1", "value": 0, "type": "dword"}], f)
    assert undo[0]["value"] is None
    harden.apply_ops(undo, f)
    assert ("HKLM", harden.SMB_KEY, "SMB1") not in f.reg


def test_firewall_apply_and_undo():
    f = Fake(fw={"Public": {"enabled": "False", "logBlocked": "False", "logAllowed": "True", "logMax": "4096"}})
    undo = harden.apply_ops([{"kind": "fw", "profile": "Public", "enabled": True},
                             {"kind": "fwlog", "profile": "Public", "blocked": True, "allowed": True, "max": 32767}], f)
    assert f.fw["Public"]["enabled"] == "True" and f.fw["Public"]["logBlocked"] == "True" and f.fw["Public"]["logMax"] == "32767"
    harden.apply_ops(undo, f)
    assert f.fw["Public"] == {"enabled": "False", "logBlocked": "False", "logAllowed": "True", "logMax": "4096"}


def test_valid_ops_rejects_tampered_undo_records():
    good = {"kind": "reg", "hive": "HKLM", "key": harden.TS_KEY, "name": "UserAuthentication", "value": 0, "type": "dword"}
    assert harden.valid_ops([good])
    assert not harden.valid_ops([dict(good, key=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", name="x")])
    assert not harden.valid_ops([dict(good, hive="HKCR")])
    assert not harden.valid_ops([{"kind": "fw", "profile": "x;calc", "enabled": True}])
    assert not harden.valid_ops([{"kind": "cmd", "run": "calc"}]) and not harden.valid_ops("x")


def test_record_keeps_first_original_state():
    store = {}
    harden.record(store, "smb1", [{"kind": "fw", "profile": "Public", "enabled": False}], now=1)
    harden.record(store, "smb1", [{"kind": "fw", "profile": "Public", "enabled": True}], now=2)
    assert store["smb1"]["t"] == 1 and store["smb1"]["ops"][0]["enabled"] is False
