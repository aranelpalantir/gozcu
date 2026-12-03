"""winget çıktısı ayrıştırma ve güvenli yol seçimi."""
import pytest

import winget

SAMPLE = (
    "\r   - \r   / \r   | \r"
    "Name                      Id                     Version      Available    Source\n"
    "-------------------------------------------------------------------------------\n"
    "Ornek Program             Ornek.Program          1.2.3        1.4.0        winget\n"
    "Baska Uygulama (x64)      Baska.Uygulama         < 2.0        2.1.5        winget\n"
    "Magaza Uygulamasi         9NBLGGH4NNS1           1.0.0.0      1.0.1.0      msstore\n"
    "3 upgrades available.\n"
    "\n"
    "The following packages have an upgrade available, but require explicit targeting for upgrade:\n"
    "Name                      Id                     Version      Available    Source\n"
    "-------------------------------------------------------------------------------\n"
    "Acik Kaynak Arac          Acik.Arac              0.9          1.0          winget\n"
)


def test_parse_two_tables_and_skips_footer():
    rows = winget.parse_upgrade(SAMPLE)
    assert [r["id"] for r in rows] == ["Ornek.Program", "Baska.Uygulama", "9NBLGGH4NNS1", "Acik.Arac"]
    assert rows[0] == {"name": "Ornek Program", "id": "Ornek.Program", "version": "1.2.3", "available": "1.4.0", "source": "winget"}
    assert rows[1]["name"] == "Baska Uygulama (x64)" and rows[1]["version"] == "< 2.0"
    assert rows[2]["source"] == "msstore"


def test_parse_turkish_headers_and_four_columns():
    txt = ("Ad            Kimlik       Sürüm   Kullanılabilir\n"
           "----------------------------------------------\n"
           "Arac          Ornek.Arac   1.0     1.1\n")
    assert winget.parse_upgrade(txt) == [{"name": "Arac", "id": "Ornek.Arac", "version": "1.0", "available": "1.1", "source": ""}]


def test_parse_empty_and_garbage():
    assert winget.parse_upgrade("") == [] and winget.parse_upgrade(None) == []
    assert winget.parse_upgrade("No installed package found matching input criteria.\n") == []
    assert winget.parse_upgrade("a b\n------\nx y\n") == []             # sütun sayısı tutmuyor


def test_parse_rejects_rows_with_bad_ids():
    txt = ("Name            Id               Version  Available Source\n"
           "------------------------------------------------------------\n"
           "Kotu            x;calc & dir     1.0      1.1       winget\n"
           "Iyi             Iyi.Paket        1.0      1.1       winget\n")
    assert [r["id"] for r in winget.parse_upgrade(txt)] == ["Iyi.Paket"]


@pytest.mark.parametrize("bad", ["", "a", "-rm", "x y", "x;y", "x&y", "../x", "x" * 200])
def test_upgrade_args_validate_id(bad):
    with pytest.raises(ValueError):
        winget.upgrade_args(bad)
    with pytest.raises(ValueError):
        winget.manual_command(bad)


def test_upgrade_args_are_a_list_with_exact_id():
    a = winget.upgrade_args("Ornek.Program")
    assert a[:4] == ["upgrade", "--id", "Ornek.Program", "--exact"] and "--disable-interactivity" in a
    assert winget.manual_command("Ornek.Program") == "winget upgrade --id Ornek.Program --exact"


ENV = {"ProgramFiles": r"C:\PF", "LOCALAPPDATA": r"C:\Users\kullanici\AppData\Local"}
ALIAS = r"C:\Users\kullanici\AppData\Local\Microsoft\WindowsApps\winget.exe"
REAL = r"C:\PF\WindowsApps\Microsoft.DesktopAppInstaller_1.22_x64__8wekyb3d8bbwe\winget.exe"


def find(admin, files, writable=lambda p: None):
    return winget.find(admin, env=ENV, glob_fn=lambda pat: [f for f in files if "WindowsApps" in f and "DesktopAppInstaller" in f],
                       exists=lambda p: p in files, writable=writable)


def test_standard_user_uses_own_alias():
    assert find(False, {ALIAS}) == (ALIAS, "")
    assert find(False, set()) == (None, "yok")


def test_admin_never_runs_user_writable_alias():
    assert find(True, {ALIAS}) == (None, "güvensiz")
    assert find(True, set()) == (None, "yok")


def test_admin_uses_protected_package_only_when_not_user_writable():
    assert find(True, {ALIAS, REAL}, writable=lambda p: False) == (REAL, "")
    assert find(True, {ALIAS, REAL}, writable=lambda p: True) == (None, "güvensiz")
    assert find(True, {ALIAS, REAL}, writable=lambda p: None) == (None, "güvensiz")      # okunamadı: güvenme
