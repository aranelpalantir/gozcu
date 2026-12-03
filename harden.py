"""Tek tıkla sertleştirme: Güvenlik Kontrolü'nde güvenle ve geri alınabilir biçimde düzeltilebilen maddeler.

Bu modül yalnızca mantığı taşır: bir düzeltmenin NE değiştireceğini (işlem listesi + onay metni) üretir, işlemleri bir
arka uç (kayıt defteri / güvenlik duvarı) üzerinde uygular ve her işlem için önceki değeri içeren "geri alma" işlemleri
döndürür. Sisteme dokunan arka uç sysdash.py içindedir; testlerde sahte bir arka uç kullanılır.

İşlem türleri (hepsi düz sözlük, JSON'a yazılabilir):
  {"kind": "reg", "hive": "HKLM"|"HKCU", "key": ..., "name": ..., "value": <int|str|None>, "type": "dword"|"sz"}
        value None ise değer silinir.
  {"kind": "fw", "profile": "Domain"|"Private"|"Public", "enabled": bool}
  {"kind": "fwlog", "profile": ..., "blocked": bool, "allowed": bool, "max": int|None}
"""
import time

PROFILES = ("Domain", "Private", "Public")
PROFILE_TR = {"Domain": "Etki alanı", "Private": "Özel", "Public": "Genel"}

TS_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
SMB_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
SMB_DRV_KEY = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
INET_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

# düzeltilebilen madde kimliği -> kısa başlık (Güvenlik Kontrolü madde kimlikleriyle aynı)
FIXABLE = {"fw": "Güvenlik duvarını aç", "fwlog": "Güvenlik duvarı günlüğünü aç", "smb1": "SMBv1'i kapat",
           "rdp": "RDP için NLA'yı aç", "proxy": "Sistem proxy'sini kaldır"}


def _reg(hive, key, name, value, typ="dword"):
    return {"kind": "reg", "hive": hive, "key": key, "name": name, "value": value, "type": typ}


def build_plan(fix_id, state):
    """-> {"ops": [...], "text": onay metni} ya da None (bu durumda düzeltilecek bir şey yok / düzeltilemez).
    state: {"profs": [Get-NetFirewallProfile satırları], "rdp": fDenyTSConnections, "nla": UserAuthentication,
            "smb1": SMB1 değeri ya da None, "smb1drv": mrxsmb10 Start değeri ya da None,
            "proxy_enable": ProxyEnable, "proxy_server": str, "pac": AutoConfigURL}"""
    if fix_id == "fw":
        off = [p["name"] for p in state.get("profs") or [] if p.get("name") in PROFILES and p.get("enabled") != "True"]
        if not off:
            return None
        ops = [{"kind": "fw", "profile": n, "enabled": True} for n in off]
        return {"ops": ops, "text": "Windows Güvenlik Duvarı şu profillerde AÇILACAK: "
                + ", ".join(PROFILE_TR[n] for n in off) + ".\nDiğer ayarlarınıza (kurallar, varsayılan eylemler) dokunulmaz."}
    if fix_id == "fwlog":
        profs = [p for p in state.get("profs") or [] if p.get("name") in PROFILES]
        if not profs or any(p.get("logBlocked") == "True" or p.get("logAllowed") == "True" for p in profs):
            return None
        ops = [{"kind": "fwlog", "profile": p["name"], "blocked": True, "allowed": True, "max": 32767} for p in profs]
        return {"ops": ops, "text": "Güvenlik duvarı günlüğü tüm profillerde AÇILACAK: engellenen ve izin verilen bağlantılar "
                "kaydedilir (en çok 32 MB, dönerek). Günlük diskte yer kaplar."}
    if fix_id == "smb1":
        ops = []
        if state.get("smb1") == 1:
            ops.append(_reg("HKLM", SMB_KEY, "SMB1", 0))
        drv = state.get("smb1drv")
        if drv is not None and drv != 4:
            ops.append(_reg("HKLM", SMB_DRV_KEY, "Start", 4))
        if not ops:
            return None
        return {"ops": ops, "text": "SMBv1 protokolü kapatılacak: sunucu tarafı (SMB1 = 0) ve istemci sürücüsü (mrxsmb10 devre dışı). "
                "Etkisi bir sonraki yeniden başlatmada tam olur. Çok eski cihazlar (eski NAS / tarayıcı) paylaşımlara bağlanamayabilir."}
    if fix_id == "rdp":
        if state.get("rdp") != 0 or state.get("nla") != 0:
            return None
        return {"ops": [_reg("HKLM", TS_KEY, "UserAuthentication", 1)],
                "text": "Uzak Masaüstü için Ağ Düzeyinde Kimlik Doğrulama (NLA) AÇILACAK. RDP açık kalır; bağlanacak istemcinin NLA "
                        "desteklemesi gerekir (modern Windows ve çoğu istemci destekler)."}
    if fix_id == "proxy":
        ops, parts = [], []
        if state.get("proxy_enable"):
            ops.append(_reg("HKCU", INET_KEY, "ProxyEnable", 0))
            parts.append("proxy kapatılacak" + (f" ({state['proxy_server']})" if state.get("proxy_server") else ""))
        if state.get("pac"):
            ops.append(_reg("HKCU", INET_KEY, "AutoConfigURL", None, "sz"))
            parts.append(f"otomatik yapılandırma betiği adresi silinecek ({state['pac']})")
        if not ops:
            return None
        return {"ops": ops, "text": "Sistem proxy'si kaldırılacak: " + "; ".join(parts) + ". Bu kullanıcı hesabının ayarıdır; "
                "kurumsal bir ağdaysanız internet erişimi kesilebilir (Geri al ile eski haline dönersiniz)."}
    return None


def apply_ops(ops, backend):
    """İşlemleri uygular; her biri için, sırası ters çevrilmiş "geri alma" işlemlerini döndürür.
    backend: read_reg(hive,key,name)->(değer,tür)|None, write_reg(hive,key,name,değer,tür), delete_reg(hive,key,name),
             get_fw(profil)->{"enabled","logBlocked","logAllowed","max"}, set_fw(profil, **alanlar)"""
    undo = []
    for op in ops:
        k = op["kind"]
        if k == "reg":
            prev = backend.read_reg(op["hive"], op["key"], op["name"])
            if op["value"] is None:
                backend.delete_reg(op["hive"], op["key"], op["name"])
            else:
                backend.write_reg(op["hive"], op["key"], op["name"], op["value"], op["type"])
            undo.append(_reg(op["hive"], op["key"], op["name"], None if prev is None else prev[0],
                             op["type"] if prev is None else prev[1]))
        elif k == "fw":
            cur = backend.get_fw(op["profile"])
            backend.set_fw(op["profile"], enabled=op["enabled"])
            undo.append({"kind": "fw", "profile": op["profile"], "enabled": cur.get("enabled") == "True"})
        elif k == "fwlog":
            cur = backend.get_fw(op["profile"])
            backend.set_fw(op["profile"], logBlocked=op["blocked"], logAllowed=op["allowed"], max=op.get("max"))
            try:
                mx = int(cur.get("logMax"))
            except (TypeError, ValueError):
                mx = None
            undo.append({"kind": "fwlog", "profile": op["profile"], "blocked": cur.get("logBlocked") == "True",
                         "allowed": cur.get("logAllowed") == "True", "max": mx})
        else:
            raise ValueError("bilinmeyen işlem: " + str(k))
    undo.reverse()
    return undo


def valid_ops(ops):
    """Diskten okunan geri alma kaydı bozulmuş / elle değiştirilmiş olabilir: yalnızca bilinen, izinli işlemleri kabul et."""
    ok_keys = {(TS_KEY, "UserAuthentication"), (SMB_KEY, "SMB1"), (SMB_DRV_KEY, "Start"),
               (INET_KEY, "ProxyEnable"), (INET_KEY, "AutoConfigURL")}
    if not isinstance(ops, list):
        return False
    for op in ops:
        if not isinstance(op, dict):
            return False
        if op.get("kind") == "reg":
            if op.get("hive") not in ("HKLM", "HKCU") or (op.get("key"), op.get("name")) not in ok_keys:
                return False
            if op.get("type") not in ("dword", "sz") or not (op.get("value") is None or isinstance(op.get("value"), (int, str))):
                return False
        elif op.get("kind") in ("fw", "fwlog"):
            if op.get("profile") not in PROFILES:
                return False
        else:
            return False
    return True


def undo_text(fix_id):
    return f"“{FIXABLE.get(fix_id, fix_id)}” düzeltmesi geri alınacak: ilk değiştirildiği andaki önceki değerler yeniden yazılır."


def record(store, fix_id, undo_ops, now=None):
    """Aynı madde iki kez düzeltilirse İLK (gerçek özgün) durum korunur: ikinci geri alma kaydı özgün değeri ezmez."""
    if fix_id in store and valid_ops(store[fix_id].get("ops")):
        return store
    store[fix_id] = {"t": now or time.time(), "ops": undo_ops}
    return store
