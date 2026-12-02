"""
Gözcü - sistem tepsisi simgesi (ek bağımlılık yok; Windows API, ctypes).

Gozcu.exe'nin penceresi yoktur; simge çalıştığını gösterir ve üç iş yapar:
  - sol tık / çift tık: paneli tarayıcıda açar,
  - üzerine gelince: kısa durum (ör. "Gözcü — 2 aktif uyarı"),
  - sağ tık: "Paneli aç" ve "Gözcü'yü kapat" menüsü.
Simge kendi iş parçacığında, gizli bir pencerenin ileti döngüsüyle çalışır. Görev çubuğu (Explorer) yeniden
başlarsa simge yeniden eklenir. Masaüstü oturumu yoksa (servis, uzak komut) sessizce devre dışı kalır.
"""
import ctypes
import itertools
import threading
import traceback
from ctypes import wintypes

WM_DESTROY, WM_CLOSE, WM_TIMER, WM_COMMAND, WM_APP = 0x0002, 0x0010, 0x0113, 0x0111, 0x8000
WM_LBUTTONUP, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_CONTEXTMENU = 0x0202, 0x0203, 0x0205, 0x007B
WM_TRAY = WM_APP + 1
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
IMAGE_ICON, LR_LOADFROMFILE, LR_DEFAULTSIZE = 1, 0x10, 0x40
MF_STRING, MF_SEPARATOR, MF_GRAYED = 0x0, 0x800, 0x1
TPM_RIGHTBUTTON, TPM_RETURNCMD, TPM_NONOTIFY = 0x2, 0x100, 0x80
IDI_APPLICATION = 32512
CMD_OPEN, CMD_QUIT = 1, 2
TIP_SECS = 5

_CLASS_SEQ = itertools.count(1)       # pencere sınıfı adı süreç içinde benzersiz olmalı
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]


class GUID(ctypes.Structure):
    _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HANDLE), ("szTip", wintypes.WCHAR * 128),
                ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
                ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64), ("dwInfoFlags", wintypes.DWORD),
                ("guidItem", GUID), ("hBalloonIcon", wintypes.HANDLE)]


def _api():
    """Kullanılan Windows işlevlerinin 64-bit uyumlu imzaları."""
    u, s, k = ctypes.WinDLL("user32", use_last_error=True), ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32")
    H, U, W, L = wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    sig = [
        (u.DefWindowProcW, (LRESULT, [H, U, W, L])), (u.RegisterClassW, (wintypes.ATOM, [ctypes.POINTER(WNDCLASSW)])),
        (u.CreateWindowExW, (H, [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int,
                                ctypes.c_int, ctypes.c_int, H, wintypes.HANDLE, wintypes.HINSTANCE, wintypes.LPVOID])),
        (u.DestroyWindow, (wintypes.BOOL, [H])), (u.PostMessageW, (wintypes.BOOL, [H, U, W, L])),
        (u.GetMessageW, (ctypes.c_int, [ctypes.POINTER(wintypes.MSG), H, U, U])),
        (u.TranslateMessage, (wintypes.BOOL, [ctypes.POINTER(wintypes.MSG)])),
        (u.DispatchMessageW, (LRESULT, [ctypes.POINTER(wintypes.MSG)])), (u.PostQuitMessage, (None, [ctypes.c_int])),
        (u.RegisterWindowMessageW, (U, [wintypes.LPCWSTR])),
        (u.LoadImageW, (wintypes.HANDLE, [wintypes.HINSTANCE, wintypes.LPCWSTR, U, ctypes.c_int, ctypes.c_int, U])),
        (u.LoadIconW, (wintypes.HANDLE, [wintypes.HINSTANCE, wintypes.LPCWSTR])),
        (u.CreatePopupMenu, (wintypes.HANDLE, [])), (u.DestroyMenu, (wintypes.BOOL, [wintypes.HANDLE])),
        (u.AppendMenuW, (wintypes.BOOL, [wintypes.HANDLE, U, ctypes.c_size_t, wintypes.LPCWSTR])),
        (u.TrackPopupMenu, (wintypes.BOOL, [wintypes.HANDLE, U, ctypes.c_int, ctypes.c_int, ctypes.c_int, H, wintypes.LPVOID])),
        (u.GetCursorPos, (wintypes.BOOL, [ctypes.POINTER(wintypes.POINT)])), (u.SetForegroundWindow, (wintypes.BOOL, [H])),
        (u.SetTimer, (ctypes.c_size_t, [H, ctypes.c_size_t, U, wintypes.LPVOID])),
        (s.Shell_NotifyIconW, (wintypes.BOOL, [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)])),
        (k.GetModuleHandleW, (wintypes.HMODULE, [wintypes.LPCWSTR])),
    ]
    for fn, (res, args) in sig:
        fn.restype, fn.argtypes = res, args
    return u, s, k


class Tray(threading.Thread):
    """
    icon_path   -> .ico dosyası (bulunamazsa Windows'un varsayılan simgesi)
    tip_fn()    -> simgenin üzerine gelince görünen metin (en çok 127 karakter)
    open_fn()   -> paneli aç
    quit_fn()   -> Gözcü'yü kapat (onay sorulmaz; menü maddesinin kendisi açık bir istektir)
    """

    def __init__(self, icon_path, tip_fn, open_fn, quit_fn, quit_label_fn=None):
        super().__init__(daemon=True)
        self.icon_path, self.tip_fn, self.open_fn, self.quit_fn = icon_path, tip_fn, open_fn, quit_fn
        self.quit_label_fn = quit_label_fn or (lambda: "Gözcü'yü kapat")
        self.hwnd = None
        self.ok = False                  # simge tepsiye eklendi mi
        self.status = "başlatılmadı"
        self.ready = threading.Event()
        self._tip = ""
        self._nid = None
        self._proc = None                # WNDPROC nesnesi çöp toplanmasın

    # ---- simge
    def _fill(self, flags):
        n = self._nid
        n.uFlags = flags
        n.szTip = (self._tip or "Gözcü")[:127]
        return n

    def _add(self):
        self.ok = bool(self.s.Shell_NotifyIconW(NIM_ADD, ctypes.byref(self._fill(NIF_MESSAGE | NIF_ICON | NIF_TIP))))
        self.status = "ok" if self.ok else "tepsiye eklenemedi (masaüstü oturumu yok olabilir)"

    def _refresh_tip(self):
        try:
            tip = str(self.tip_fn() or "Gözcü")[:127]
        except Exception:
            tip = "Gözcü"
        if tip != self._tip:
            self._tip = tip
            if self.ok:
                self.s.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(self._fill(NIF_TIP)))

    def _menu(self):
        u = self.u
        m = u.CreatePopupMenu()
        u.AppendMenuW(m, MF_STRING | MF_GRAYED, 0, self._tip or "Gözcü")
        u.AppendMenuW(m, MF_SEPARATOR, 0, None)
        u.AppendMenuW(m, MF_STRING, CMD_OPEN, "Paneli aç")
        try:
            label = str(self.quit_label_fn())
        except Exception:
            label = "Gözcü'yü kapat"
        u.AppendMenuW(m, MF_STRING, CMD_QUIT, label)
        pt = wintypes.POINT()
        u.GetCursorPos(ctypes.byref(pt))
        u.SetForegroundWindow(self.hwnd)          # menü dışına tıklayınca kapanması için gerekli
        cmd = u.TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, self.hwnd, None)
        u.DestroyMenu(m)
        self._command(cmd)

    def _command(self, cmd):
        fn = {CMD_OPEN: self.open_fn, CMD_QUIT: self.quit_fn}.get(cmd)
        if fn:                                    # ileti döngüsünü bekletme: ayrı iş parçacığında çalıştır
            threading.Thread(target=self._safe, args=(fn,), daemon=True).start()

    @staticmethod
    def _safe(fn):
        try:
            fn()
        except Exception:
            traceback.print_exc()

    # ---- pencere
    def _wndproc(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_TRAY:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    self._command(CMD_OPEN)
                elif ev in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._menu()
                return 0
            if msg == WM_COMMAND:
                self._command(wparam & 0xFFFF)
                return 0
            if msg == WM_TIMER:
                self._refresh_tip()
                return 0
            if msg == self._taskbar_created and msg:
                self._add()                        # Explorer yeniden başladı: simgeyi geri koy
                return 0
            if msg == WM_CLOSE:
                self.u.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                if self.ok:
                    self.s.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
                    self.ok = False
                self.u.PostQuitMessage(0)
                return 0
        except Exception:
            traceback.print_exc()
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)

    def run(self):
        try:
            self.u, self.s, k = _api()
            u = self.u
            hinst = k.GetModuleHandleW(None)
            self._proc = WNDPROC(self._wndproc)
            cls = WNDCLASSW()
            cls.lpfnWndProc, cls.hInstance = self._proc, hinst
            cls.lpszClassName = f"GozcuTray{next(_CLASS_SEQ)}"
            if not u.RegisterClassW(ctypes.byref(cls)):
                raise OSError("pencere sınıfı kaydedilemedi")
            self._taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")
            self.hwnd = u.CreateWindowExW(0, cls.lpszClassName, "Gözcü", 0, 0, 0, 0, 0, None, None, hinst, None)
            if not self.hwnd:
                raise OSError("gizli pencere oluşturulamadı")
            icon = u.LoadImageW(None, self.icon_path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE) if self.icon_path else None
            if not icon:
                icon = u.LoadIconW(None, ctypes.cast(IDI_APPLICATION, wintypes.LPCWSTR))
            n = self._nid = NOTIFYICONDATAW()
            n.cbSize, n.hWnd, n.uID, n.uCallbackMessage, n.hIcon = ctypes.sizeof(n), self.hwnd, 1, WM_TRAY, icon
            self._refresh_tip()
            self._add()
            u.SetTimer(self.hwnd, 1, TIP_SECS * 1000, None)
        except Exception as e:
            self.status = f"başlatılamadı: {e}"
            self.ready.set()
            return
        self.ready.set()
        msg = wintypes.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))

    def stop(self, wait=2.0):
        """Simgeyi kaldırır. Süreç kapanmadan önce çağrılmalı; yoksa simge üzerine gelinene dek 'hayalet' kalır."""
        if self.hwnd and self.is_alive():
            self.u.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
            self.join(wait)
