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


class _GUID(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_ulong), ("d2", ctypes.c_ushort), ("d3", ctypes.c_ushort), ("d4", ctypes.c_ubyte * 8)]


def _known_folder(fid, fallback):
    """Windows'un bilinen klasörü (SHGetKnownFolderPath); ortam değişkeninden değil Windows'tan sorulur."""
    try:
        out = ctypes.c_wchar_p()
        sh = ctypes.windll.shell32
        sh.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_GUID), ctypes.c_ulong, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.c_wchar_p)]
        if sh.SHGetKnownFolderPath(ctypes.byref(fid), 0, None, ctypes.byref(out)) == 0:
            try:
                if out.value and os.path.isdir(out.value):
                    return out.value
            finally:
                ctypes.windll.ole32.CoTaskMemFree(out)
    except (OSError, AttributeError):
        pass
    return os.path.join(os.path.splitdrive(WINDIR)[0] + "\\", fallback)


def _program_data():
    """C:\\ProgramData. Kullanıcı kendi ortamında ProgramData'yı değiştirebilir; yönetici olarak çalışan Gözcü korumalı
    dosyalarını onun gösterdiği yere koymamalı."""
    return _known_folder(_GUID(0x62AB5D82, 0xFDC1, 0x4DC3, (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97)),
                         "ProgramData")


PROGRAMDATA = _program_data()
PROGRAMFILES = _known_folder(_GUID(0x905E63B6, 0xC1BF, 0x494E, (ctypes.c_ubyte * 8)(0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A)),
                             "Program Files")
# Mağaza / MSIX paketleri: exe'nin kendisinde imza yoktur, paket imzalıdır ve Windows kurarken doğrular. Yalnızca
# yöneticilerin (TrustedInstaller) yazabildiği gerçek paket klasörleri sayılır; adında "WindowsApps" geçen başka bir klasör
# (ör. kullanıcının yazabildiği %LOCALAPPDATA%\Microsoft\WindowsApps) sayılmaz.
def _package_dirs():
    return tuple(os.path.normcase(os.path.join(d, "")) for d in (os.path.join(PROGRAMFILES, "WindowsApps"),
                                                                 os.path.join(WINDIR, "SystemApps")))


def is_packaged(path):
    return bool(path) and os.path.normcase(os.path.normpath(str(path))).startswith(_package_dirs())


PROGRAMFILES_X86 = _known_folder(_GUID(0x7C5A40EF, 0xA0FB, 0x4BFC, (ctypes.c_ubyte * 8)(0x87, 0x4A, 0xC0, 0xF2, 0xE0, 0xB9, 0xFA, 0x8E)),
                                 "Program Files (x86)")


# ---- güvenlik tanımlayıcısı (sahip + izinler) SDDL metni olarak
_OWNER_SI, _DACL_SI, _PROTECTED_DACL_SI = 0x1, 0x4, 0x80000000


def _adv():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.GetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                          ctypes.POINTER(ctypes.c_void_p)]
    adv.SetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p,
                                          ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p]
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    adv.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int),
                                              ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_int)]
    k32 = ctypes.WinDLL("kernel32")
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    return adv, k32


def read_sddl(path):
    """Dosyanın / klasörün sahibini ve izinlerini SDDL olarak döner (ör. 'O:BAD:PAI(A;OICI;FA;;;BA)'). Hesaplar dilden
    bağımsız kısaltmalar ya da SID olarak yazılır. Okunamazsa OSError."""
    adv, k32 = _adv()
    sd = ctypes.c_void_p()
    rc = adv.GetNamedSecurityInfoW(path, 1, _OWNER_SI | _DACL_SI, None, None, None, None, ctypes.byref(sd))
    if rc != 0:
        raise OSError(rc, "güvenlik bilgisi okunamadı", path)
    try:
        s = ctypes.c_wchar_p()
        if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, _OWNER_SI | _DACL_SI,
                                                                         ctypes.byref(s), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return s.value
        finally:
            k32.LocalFree(s)
    finally:
        k32.LocalFree(sd)


def set_dacl(path, sddl_dacl):
    """İzin listesini SDDL'deki listeyle bütünüyle değiştirir (ör. 'D:PAI(A;OICI;FA;;;BA)'); üst klasörden izin
    devralınmaz. Listede olmayan her izin (başkasının önceden eklediği dahil) kalkar. Hata olursa OSError."""
    adv, k32 = _adv()
    sd = ctypes.c_void_p()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_dacl, 1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, defaulted, dacl = ctypes.c_int(), ctypes.c_int(), ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        rc = adv.SetNamedSecurityInfoW(path, 1, _DACL_SI | _PROTECTED_DACL_SI, None, None, dacl, None)
        if rc != 0:
            raise OSError(rc, "izinler değiştirilemedi", path)
    finally:
        k32.LocalFree(sd)


# ---- "standart yetkili programlar bu dosyaya / klasöre yazabilir mi?"
# veri yaz, ekle, alt öğe sil, sil, izinleri değiştir, sahipliği al; eşlenmemiş genel haklar (GENERIC_ALL / GENERIC_WRITE)
_WRITE_MASK = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000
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
                    return None                       # denetlenemedi: "yazılamaz" denmez
                try:
                    t = _TRUSTEE(None, 0, 0, 0, sid.value)          # TRUSTEE_IS_SID
                    mask = ctypes.c_ulong(0)
                    if adv.GetEffectiveRightsFromAclW(dacl, ctypes.byref(t), ctypes.byref(mask)) != 0:
                        return None
                    if mask.value & _WRITE_MASK:
                        return True
                finally:
                    k32.LocalFree(sid)
            return False
        finally:
            k32.LocalFree(sd)
    except (OSError, AttributeError):
        return None
