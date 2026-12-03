"""
Gözcü - Windows yardımcı programlarının tam yolları.

Gözcü çoğu zaman yönetici olarak çalışır. Bir yardımcı programı yalnızca adıyla ("powershell.exe") başlatmak, Windows'un
onu önce çalışma klasöründe aramasına yol açar; o klasör standart yetkili bir programın yazabildiği bir yerse
(ör. %LOCALAPPDATA%) oraya bırakılan sahte bir powershell.exe yönetici yetkisiyle çalışır. Bu yüzden her yardımcı program
sistem klasöründeki tam yoluyla çağrılır. Sistem klasörü ortam değişkeninden değil, Windows'un kendisinden sorulur.
"""
import ctypes
import os


def _system_dir():
    try:
        buf = ctypes.create_unicode_buffer(260)
        n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
        if 0 < n < 260 and os.path.isdir(buf.value):
            return buf.value
    except (OSError, AttributeError):
        pass
    return os.path.join(os.environ.get("SystemRoot") or r"C:\Windows", "System32")


SYS32 = _system_dir()
WINDIR = os.path.dirname(SYS32)
POWERSHELL = os.path.join(SYS32, "WindowsPowerShell", "v1.0", "powershell.exe")
EXPLORER = os.path.join(WINDIR, "explorer.exe")


def exe(name):
    """System32'deki bir programın tam yolu: exe("netsh.exe")"""
    return os.path.join(SYS32, name)


# ---- "standart yetkili programlar bu dosyaya / klasöre yazabilir mi?"
_WRITE_MASK = 0x2 | 0x4 | 0x10000 | 0x40000 | 0x80000      # veri yaz, ekle, sil, izinleri değiştir, sahipliği al
_USER_SIDS = ("S-1-5-11", "S-1-5-32-545", "S-1-1-0", "S-1-5-4")     # Authenticated Users, Users, Everyone, INTERACTIVE


class _TRUSTEE(ctypes.Structure):
    _fields_ = [("pMultipleTrustee", ctypes.c_void_p), ("MultipleTrusteeOperation", ctypes.c_int),
                ("TrusteeForm", ctypes.c_int), ("TrusteeType", ctypes.c_int), ("ptstrName", ctypes.c_void_p)]


def writable_by_users(path):
    """Yönetici olmayan hesaplar (Users, Authenticated Users, Everyone) bu yola yazabiliyor / silebiliyor mu?
    -> True / False; okunamazsa None. Gözcü yönetici olarak çalışırken kendi exe'sinin böyle bir yerde durması,
    standart yetkili bir programın exe'yi değiştirip yönetici yetkisi kazanabilmesi demektir."""
    try:
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32")
        k32.LocalFree.argtypes = [ctypes.c_void_p]
        dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
        adv.GetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p,
                                              ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        if adv.GetNamedSecurityInfoW(path, 1, 4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd)) != 0:   # SE_FILE_OBJECT, DACL
            return None
        try:
            if not dacl.value:
                return True                       # DACL yok: herkes her şeyi yapabilir
            adv.ConvertStringSidToSidW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
            adv.GetEffectiveRightsFromAclW.argtypes = [ctypes.c_void_p, ctypes.POINTER(_TRUSTEE), ctypes.POINTER(ctypes.c_ulong)]
            for sid_s in _USER_SIDS:
                sid = ctypes.c_void_p()
                if not adv.ConvertStringSidToSidW(sid_s, ctypes.byref(sid)):
                    continue
                try:
                    t = _TRUSTEE(None, 0, 0, 0, sid.value)          # TRUSTEE_IS_SID
                    mask = ctypes.c_ulong(0)
                    if adv.GetEffectiveRightsFromAclW(dacl, ctypes.byref(t), ctypes.byref(mask)) == 0 and mask.value & _WRITE_MASK:
                        return True
                finally:
                    k32.LocalFree(sid)
            return False
        finally:
            k32.LocalFree(sd)
    except (OSError, AttributeError):
        return None
