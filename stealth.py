"""
Gözcü - gizli kalıcılık ve Defender ayarları.

Başlangıç öğesi, görev ve servis listelerinde görünmeyen ama kendiliğinden kod çalıştıran yerler:
  ifeo     Image File Execution Options "Debugger" (bir program açılınca onun yerine başkası çalışır) ve
           SilentProcessExit "MonitorProcess" (program kapanınca başkası çalışır)
  appinit  AppInit_DLLs / AppCertDlls (programların içine yüklenen DLL'ler)
  wmi      WMI olay abonelikleri (bir olay olunca komut ya da betik çalıştırır)
Ayrıca zararlıların antivirüsten saklanmak için değiştirdiği ayarlar:
  defex    Microsoft Defender dışlamaları (okumak yönetici ister)
  defrt    Defender gerçek zamanlı korumasının kapatılması

Hepsi salt okunurdur. Karşılaştırmayı persist.py yapar. Okunamayan kategori sonuçta hiç yer almaz: "boş" ile
"okunamadı" karışırsa her kayıt sonradan "yeni eklendi" görünürdü.
"""
import hashlib
import winreg

_NT = r"Microsoft\Windows NT\CurrentVersion"
_ROOTS = (("SOFTWARE", ""), (r"SOFTWARE\WOW6432Node", " (32-bit)"))
_DEF = r"SOFTWARE\Microsoft\Windows Defender"
_DEF_POL = r"SOFTWARE\Policies\Microsoft\Windows Defender"
MAX_TEXT = 1500

# Kilit ekranından SYSTEM yetkisiyle açılabilen programlar: bunlara Debugger konması bilinen bir arka kapıdır
ACCESSIBILITY = {"sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe"}
RISKY_EXT = {"exe", "dll", "scr", "com", "bat", "cmd", "ps1", "vbs", "js", "msi", "hta"}

# Abonelikler root\subscription'da durur; root\default da kullanılabilir (sınıf orada yoksa sessizce geçilir)
PS_WMI = r"""
$rows=@()
try {
  foreach($ns in 'root/subscription','root/default'){
    $ea = if($ns -eq 'root/subscription'){'Stop'}else{'SilentlyContinue'}
    $f=@{}; Get-CimInstance -Namespace $ns -ClassName __EventFilter -EA $ea | ForEach-Object { $f[$_.Name]=$_.Query }
    $b=@{}; Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -EA $ea | ForEach-Object {
      $k="$($_.Consumer.CimSystemProperties.ClassName)|$($_.Consumer.Name)"; $b[$k]=@($b[$k])+@($f[$_.Filter.Name]) }
    foreach($c in 'CommandLineEventConsumer','ActiveScriptEventConsumer'){
      Get-CimInstance -Namespace $ns -ClassName $c -EA $ea | ForEach-Object {
        $q=$b["$c|$($_.Name)"]
        $rows+=[pscustomobject]@{ ns=$ns; cls=$c; name=$_.Name; exe=$_.ExecutablePath; cmd=$_.CommandLineTemplate;
          text=$_.ScriptText; file=$_.ScriptFileName; bound=($null -ne $q); q=((@($q)|Where-Object{$_}) -join ' ; ') } } }
  }
  [pscustomobject]@{ ok=$true; rows=@($rows) } | ConvertTo-Json -Compress -Depth 4
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
"""


class Registry:
    """HKLM okuyucu. Anahtar yoksa boş döner; okuma izni yoksa PermissionError yükselir."""

    @staticmethod
    def _open(path):
        try:
            return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except FileNotFoundError:
            return None

    def values(self, path):
        k = self._open(path)
        out = {}
        if k is None:
            return out
        with k:
            for i in range(winreg.QueryInfoKey(k)[1]):
                try:
                    n, v, _ = winreg.EnumValue(k, i)
                except OSError:
                    break
                out[n] = v
        return out

    def subkeys(self, path):
        k = self._open(path)
        if k is None:
            return []
        out = []
        with k:
            for i in range(winreg.QueryInfoKey(k)[0]):
                try:
                    out.append(winreg.EnumKey(k, i))
                except OSError:
                    break
        return out


def _row(cat, source, name, cmd, high=False, enabled=True):
    return {"cat": cat, "source": source, "name": str(name), "cmd": str(cmd), "high": bool(high), "enabled": bool(enabled)}


def _get(values, name):
    """Kayıt defteri değer adları büyük/küçük harfe duyarsızdır."""
    return next((v for n, v in values.items() if n.lower() == name), None)


def _on(v):
    try:
        return int(v or 0) != 0
    except (TypeError, ValueError):
        return False


def ifeo(reg):
    rows, seen = [], set()
    for root, bits in _ROOTS:
        for sub, value, label in (("Image File Execution Options", "debugger", "IFEO Debugger"),
                                  ("SilentProcessExit", "monitorprocess", "SilentProcessExit")):
            base = f"{root}\\{_NT}\\{sub}"
            for exe in reg.subkeys(base):
                paths = [exe]
                try:
                    if value == "debugger":      # UseFilter: yalnızca belirli bir yoldaki program için alt anahtar
                        paths += [f"{exe}\\{s}" for s in reg.subkeys(f"{base}\\{exe}")]
                    vals = [(p, reg.values(f"{base}\\{p}")) for p in paths]
                except PermissionError:
                    continue      # Windows bazı programların anahtarını (Defender) standart kullanıcıya kapatır; ötekiler izlensin
                for p, v in vals:
                    cmd = str(_get(v, value) or "").strip()
                    if not cmd or (label, p.lower(), cmd.lower()) in seen:     # iki görünüm aynı kaydı gösterebilir
                        continue
                    seen.add((label, p.lower(), cmd.lower()))
                    rows.append(_row("ifeo", label + bits, p, cmd, exe.lower() in ACCESSIBILITY))
    return rows


def appinit(reg):
    rows = []
    for root, bits in _ROOTS:
        v = reg.values(f"{root}\\{_NT}\\Windows")
        dlls = str(_get(v, "appinit_dlls") or "").strip()
        if dlls:
            on = _on(_get(v, "loadappinit_dlls"))
            rows.append(_row("appinit", "AppInit_DLLs" + bits, "AppInit_DLLs", dlls + ("" if on else " (yükleme kapalı)"), enabled=on))
    for n, dll in reg.values(r"SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls").items():
        if str(dll or "").strip():
            rows.append(_row("appinit", "AppCertDlls", n or "(varsayılan)", dll, high=True))
    return rows


def wmi_rows(data):
    """PS_WMI çıktısı -> satırlar. Beklenen biçimde değilse ValueError (okunamadı sayılır)."""
    if not data or not isinstance(data[0], dict) or data[0].get("ok") is not True:
        raise ValueError("WMI abonelikleri okunamadı")
    raw = data[0].get("rows") or []
    rows = []
    for r in [raw] if isinstance(raw, dict) else raw:
        script = r.get("cls") == "ActiveScriptEventConsumer"
        if script:
            text = "betik: " + str(r.get("file") or r.get("text") or "")
        else:
            text = " ".join(x for x in (str(r.get("exe") or ""), str(r.get("cmd") or "")) if x)
        if r.get("q"):
            text += f" [olay: {r['q']}]"
        if not r.get("bound"):
            text += " (olaya bağlı değil)"
        if len(text) > MAX_TEXT:                 # kısaltılan kısımdaki değişiklik de fark edilsin
            text = text[:MAX_TEXT] + "… #" + hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
        rows.append(_row("wmi", "WMI " + str(r.get("ns") or ""), r.get("name") or "", text, script, r.get("bound")))
    return rows


def _broad(kind, value):
    """Çok geniş dışlama: sürücünün tamamı ya da çalıştırılabilir bir dosya türü."""
    v = value.strip().lower()
    if kind == "Uzantı":
        return v.lstrip("*.") in RISKY_EXT
    v = v.rstrip("\\*")
    return kind == "Yol" and (not v or (len(v) == 2 and v[1] == ":"))


def exclusion_paths(reg):
    """İlkeyle gelmeyen dosya / klasör dışlamaları. Yönetici değilse PermissionError."""
    return [n for n in reg.values(_DEF + r"\Exclusions\Paths") if n]


def defender_exclusions(reg, suspicious=lambda cmd: False):
    rows = []
    for base, pol in ((_DEF, ""), (_DEF_POL, " (ilke)")):
        for sub, kind in (("Paths", "Yol"), ("Extensions", "Uzantı"), ("Processes", "İşlem")):
            for n in reg.values(f"{base}\\Exclusions\\{sub}"):
                if n:
                    rows.append(_row("defex", f"Defender dışlaması: {kind}{pol}", n, n,
                                     _broad(kind, n) or suspicious(n + "\\")))
                    rows[-1]["removable"] = sub == "Paths" and not pol      # defexcl.py yalnızca bunları kaldırır
    return rows


def defender_realtime(reg):
    rows = []
    for base, pol in ((_DEF, ""), (_DEF_POL, " (ilke)")):
        for path, value, name in ((f"{base}\\Real-Time Protection", "disablerealtimemonitoring", "Gerçek zamanlı koruma"),
                                  (base, "disableantispyware", "Microsoft Defender")):
            if _on(_get(reg.values(path), value)):
                rows.append(_row("defrt", "Defender ayarı" + pol, name, "kapalı", high=True))
    return rows


def collect(reg, wmi, suspicious=lambda cmd: False):
    """-> (satırlar, okunan kategoriler, notlar). `wmi()` WMI satırlarını döndürür ya da hata yükseltir."""
    rows, ok, notes = [], set(), []
    for cat, fn, label in (("ifeo", lambda: ifeo(reg), "Program yönlendirmeleri (IFEO)"),
                           ("appinit", lambda: appinit(reg), "AppInit / AppCert DLL'leri"),
                           ("wmi", wmi, "WMI olay abonelikleri"),
                           ("defex", lambda: defender_exclusions(reg, suspicious), "Defender dışlamaları"),
                           ("defrt", lambda: defender_realtime(reg), "Defender koruma ayarı")):
        try:
            got = fn()
        except PermissionError:
            notes.append(f"{label} için yönetici gerekir")
            continue
        except Exception as e:  # noqa: BLE001 - bir kaynağın hatası ötekileri engellemesin
            notes.append(f"{label} okunamadı: {str(e)[:150]}")
            continue
        for r in got:
            r["high"] = r["high"] or (cat != "defrt" and suspicious(r["cmd"]))
        rows += got
        ok.add(cat)
    return rows, ok, notes


def snapshot(rows, ok):
    """persist.diff için {kategori: {anahtar: komut}}; yalnızca okunabilen kategoriler."""
    snap = {c: {} for c in ok}
    for r in rows:
        if r["cat"] in snap:
            snap[r["cat"]][f'{r["source"]} | {r["name"]}'] = r["cmd"]
    return snap


def high_keys(rows):
    return {(r["cat"], f'{r["source"]} | {r["name"]}') for r in rows if r["high"]}
