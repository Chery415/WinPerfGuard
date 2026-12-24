"""Windows OS integration (zero admin, zero WMI, zero PowerShell).

Provides:
- ``SingleInstanceMutex``: named mutex preventing duplicate daemon instances.
- ``is_foreground_hung``: ``user32.IsHungAppWindow`` check on foreground HWND.
- ``create_shortcut_lnk``: pure ``ctypes`` COM ``IShellLinkW`` shortcut writer.
- ``AutoStartManager``: 3-tier Standard-User fallback
  (``HKCU Run`` -> ``Startup .lnk`` -> ``schtasks /SC ONLOGON /RL LIMITED``).
- ``ShutdownWatcher``: hidden Win32 window listening for ``WM_QUERYENDSESSION``
  and ``WM_ENDSESSION`` to flush SQLite WAL checkpoints before OS shutdown.
"""

from __future__ import annotations

from collections.abc import Callable
import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
import threading
import uuid
import winreg

DEFAULT_MUTEX_NAME = r"Local\WinPerfGuard_v1_2_Daemon_Mutex"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_VALUE_NAME = "WinPerfGuard"
TASK_NAME = "WinPerfGuard"

ERROR_ALREADY_EXISTS = 183
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
WS_EX_TOOLWINDOW = 0x00000080
WS_POPUP = 0x80000000
HWND_MESSAGE = wt.HWND(-3)

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

LRESULT = ctypes.c_ssize_t
WPARAM = ctypes.c_size_t
LPARAM = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wt.HWND, wt.UINT, WPARAM, LPARAM)


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid(cls, text: str) -> _GUID:
        parsed = uuid.UUID(text)
        data4 = (ctypes.c_ubyte * 8)(*parsed.bytes[8:])
        return cls(
            parsed.time_low, parsed.time_mid, parsed.time_hi_version, data4
        )


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HCURSOR),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
    ]


_CLSID_SHELL_LINK = _GUID.from_uuid("{00021401-0000-0000-C000-000000000046}")
_IID_ISHELL_LINK_W = _GUID.from_uuid("{000214F9-0000-0000-C000-000000000046}")
_IID_IPERSIST_FILE = _GUID.from_uuid("{0000010B-0000-0000-C000-000000000046}")
_CLSCTX_INPROC_SERVER = 1
_COINIT_APARTMENTTHREADED = 2


def _com_vcall(ptr: ctypes.c_void_p, index: int, restype: object, *args: tuple[object, object]) -> object:
    vtable = ctypes.cast(
        ptr, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
    ).contents
    argtypes = [a for a, _ in args]
    values = [v for _, v in args]
    func = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)(vtable[index])
    return func(ptr, *values)


def create_shortcut_lnk(
    lnk_path: Path | str,
    target_path: Path | str,
    *,
    arguments: str = "",
    working_dir: str = "",
    description: str = "WinPerfGuard",
) -> Path:
    """Create a Windows ``.lnk`` shortcut via pure ``ctypes`` COM."""
    if sys.platform != "win32":
        raise OSError("Shortcut creation is only supported on Windows.")

    out_path = Path(lnk_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    target = str(target_path)
    workdir = working_dir or str(Path(target).parent)

    ole32 = ctypes.OleDLL("ole32")
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wt.DWORD]
    ole32.CoInitializeEx.restype = ctypes.c_long
    ole32.CoCreateInstance.argtypes = [
        ctypes.POINTER(_GUID),
        ctypes.c_void_p,
        wt.DWORD,
        ctypes.POINTER(_GUID),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    ole32.CoCreateInstance.restype = ctypes.c_long
    ole32.CoUninitialize.argtypes = []

    hr_init = ole32.CoInitializeEx(None, _COINIT_APARTMENTTHREADED)
    co_inited = hr_init in (0, 1)
    try:
        shell_link = ctypes.c_void_p()
        hr = ole32.CoCreateInstance(
            ctypes.byref(_CLSID_SHELL_LINK),
            None,
            _CLSCTX_INPROC_SERVER,
            ctypes.byref(_IID_ISHELL_LINK_W),
            ctypes.byref(shell_link),
        )
        if hr != 0 or not shell_link.value:
            raise OSError(f"CoCreateInstance(ShellLink) failed: 0x{hr & 0xFFFFFFFF:08X}")
        try:
            _com_vcall(shell_link, 20, ctypes.c_long, (wt.LPCWSTR, target))  # SetPath
            _com_vcall(shell_link, 11, ctypes.c_long, (wt.LPCWSTR, arguments))  # SetArguments
            _com_vcall(shell_link, 9, ctypes.c_long, (wt.LPCWSTR, workdir))  # SetWorkingDirectory
            _com_vcall(shell_link, 7, ctypes.c_long, (wt.LPCWSTR, description))  # SetDescription

            persist_file = ctypes.c_void_p()
            hr_qi = _com_vcall(
                shell_link,
                0,
                ctypes.c_long,
                (ctypes.POINTER(_GUID), ctypes.byref(_IID_IPERSIST_FILE)),
                (ctypes.POINTER(ctypes.c_void_p), ctypes.byref(persist_file)),
            )
            if hr_qi != 0 or not persist_file.value:
                raise OSError(f"QueryInterface(IPersistFile) failed: 0x{hr_qi & 0xFFFFFFFF:08X}")
            try:
                hr_save = _com_vcall(
                    persist_file,
                    6,
                    ctypes.c_long,
                    (wt.LPCWSTR, str(out_path)),
                    (wt.BOOL, True),
                )  # Save
                if hr_save != 0:
                    raise OSError(f"IPersistFile.Save failed: 0x{hr_save & 0xFFFFFFFF:08X}")
            finally:
                _com_vcall(persist_file, 2, wt.ULONG)  # Release
        finally:
            _com_vcall(shell_link, 2, wt.ULONG)  # Release
    finally:
        if co_inited:
            ole32.CoUninitialize()

    return out_path


class SingleInstanceMutex:
    """Windows named mutex ensuring only one daemon runs per user session."""

    def __init__(self, name: str = DEFAULT_MUTEX_NAME) -> None:
        self.name = name
        self._handle: wt.HANDLE | None = None
        self._kernel32 = (
            ctypes.WinDLL("kernel32", use_last_error=True)
            if sys.platform == "win32"
            else None
        )
        if self._kernel32 is not None:
            self._kernel32.CreateMutexW.argtypes = [
                ctypes.c_void_p,
                wt.BOOL,
                wt.LPCWSTR,
            ]
            self._kernel32.CreateMutexW.restype = wt.HANDLE
            self._kernel32.CloseHandle.argtypes = [wt.HANDLE]
            self._kernel32.CloseHandle.restype = wt.BOOL

    def acquire(self) -> bool:
        if self._kernel32 is None:
            return True
        if self._handle is not None:
            return True

        ctypes.set_last_error(0)
        handle = self._kernel32.CreateMutexW(None, False, self.name)
        err = ctypes.get_last_error()
        if not handle:
            return False
        if err == ERROR_ALREADY_EXISTS:
            self._kernel32.CloseHandle(handle)
            return False
        self._handle = handle
        return True

    def release(self) -> None:
        if self._kernel32 is not None and self._handle is not None:
            try:
                self._kernel32.CloseHandle(self._handle)
            finally:
                self._handle = None

    def __enter__(self) -> SingleInstanceMutex:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.release()


def is_foreground_hung() -> bool:
    """Return True if the current Windows foreground window is unresponsive."""
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetForegroundWindow.restype = wt.HWND
        user32.IsHungAppWindow.argtypes = [wt.HWND]
        user32.IsHungAppWindow.restype = wt.BOOL
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        return bool(user32.IsHungAppWindow(hwnd))
    except OSError:
        return False


@dataclass(frozen=True)
class AutoStartResult:
    """Outcome of querying or configuring Standard-User logon auto-start."""

    enabled: bool
    method: str  # "HKCU_RUN" | "STARTUP_LNK" | "TASK_SCHEDULER" | "NONE"
    detail: str


def _default_startup_lnk_path() -> Path:
    appdata = os.environ.get("APPDATA") or str(
        Path.home() / "AppData" / "Roaming"
    )
    return (
        Path(appdata)
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
        / f"{APP_VALUE_NAME}.lnk"
    )


class AutoStartManager:
    """Three-tier Standard-User logon auto-start manager.

    Fallback order:
    1. ``HKCU_RUN``: ``HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run``
    2. ``STARTUP_LNK``: User Startup folder ``.lnk`` via ``ctypes`` COM
    3. ``TASK_SCHEDULER``: ``schtasks /Create /SC ONLOGON /RL LIMITED``
    """

    def __init__(
        self,
        *,
        value_name: str = APP_VALUE_NAME,
        task_name: str = TASK_NAME,
        lnk_path: Path | None = None,
        enable_hkcu_fn: Callable[[str], None] | None = None,
        enable_lnk_fn: Callable[[Path, str, str], None] | None = None,
        enable_task_fn: Callable[[str], None] | None = None,
        disable_hkcu_fn: Callable[[], None] | None = None,
        disable_lnk_fn: Callable[[Path], None] | None = None,
        disable_task_fn: Callable[[], None] | None = None,
        status_hkcu_fn: Callable[[], str | None] | None = None,
        status_lnk_fn: Callable[[Path], bool] | None = None,
        status_task_fn: Callable[[], bool] | None = None,
    ) -> None:
        self.value_name = value_name
        self.task_name = task_name
        self.lnk_path = lnk_path or _default_startup_lnk_path()

        self._enable_hkcu = enable_hkcu_fn or self._default_enable_hkcu
        self._enable_lnk = enable_lnk_fn or self._default_enable_lnk
        self._enable_task = enable_task_fn or self._default_enable_task
        self._disable_hkcu = disable_hkcu_fn or self._default_disable_hkcu
        self._disable_lnk = disable_lnk_fn or self._default_disable_lnk
        self._disable_task = disable_task_fn or self._default_disable_task
        self._status_hkcu = status_hkcu_fn or self._default_status_hkcu
        self._status_lnk = status_lnk_fn or self._default_status_lnk
        self._status_task = status_task_fn or self._default_status_task

    def _default_enable_hkcu(self, command: str) -> None:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE
        ) as key:
            winreg.SetValueEx(key, self.value_name, 0, winreg.REG_SZ, command)

    def _default_enable_lnk(
        self, lnk_path: Path, exe_path: str, args: str
    ) -> None:
        create_shortcut_lnk(
            lnk_path,
            exe_path,
            arguments=args,
            working_dir=str(Path(exe_path).parent),
            description=self.value_name,
        )

    def _default_enable_task(self, command: str) -> None:
        proc = subprocess.run(
            [
                "schtasks",
                "/Create",
                "/TN",
                self.task_name,
                "/SC",
                "ONLOGON",
                "/RL",
                "LIMITED",
                "/F",
                "/TR",
                command,
            ],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise OSError(proc.stderr.strip() or proc.stdout.strip() or "schtasks failed")

    def _default_disable_hkcu(self) -> None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE
            ) as key:
                winreg.DeleteValue(key, self.value_name)
        except FileNotFoundError:
            pass

    def _default_disable_lnk(self, lnk_path: Path) -> None:
        lnk_path.unlink(missing_ok=True)

    def _default_disable_task(self) -> None:
        subprocess.run(
            ["schtasks", "/Delete", "/TN", self.task_name, "/F"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=15,
            check=False,
        )

    def _default_status_hkcu(self) -> str | None:
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ
            ) as key:
                val, _ = winreg.QueryValueEx(key, self.value_name)
                return str(val) if val else None
        except OSError:
            return None

    def _default_status_lnk(self, lnk_path: Path) -> bool:
        return lnk_path.exists()

    def _default_status_task(self) -> bool:
        try:
            proc = subprocess.run(
                ["schtasks", "/Query", "/TN", self.task_name],
                capture_output=True,
                text=True,
                creationflags=CREATE_NO_WINDOW,
                timeout=10,
                check=False,
            )
            return proc.returncode == 0
        except OSError:
            return False

    def enable(
        self, exe_path: Path | str, args: str = "--daemon"
    ) -> AutoStartResult:
        """Enable auto-start using the highest-priority permitted tier."""
        exe_str = str(Path(exe_path).resolve())
        command = f'"{exe_str}" {args}'.strip()
        errors: list[str] = []

        # Tier 1: HKCU Run
        try:
            self._enable_hkcu(command)
            return AutoStartResult(True, "HKCU_RUN", command)
        except Exception as exc:
            errors.append(f"HKCU_RUN: {exc}")

        # Tier 2: Startup folder .lnk
        try:
            self._enable_lnk(self.lnk_path, exe_str, args)
            return AutoStartResult(True, "STARTUP_LNK", str(self.lnk_path))
        except Exception as exc:
            errors.append(f"STARTUP_LNK: {exc}")

        # Tier 3: Limited Task Scheduler logon task
        try:
            self._enable_task(command)
            return AutoStartResult(True, "TASK_SCHEDULER", self.task_name)
        except Exception as exc:
            errors.append(f"TASK_SCHEDULER: {exc}")

        return AutoStartResult(False, "NONE", "; ".join(errors))

    def disable(self) -> bool:
        """Remove auto-start entries across all three tiers."""
        ok = True
        for fn in (
            self._disable_hkcu,
            lambda: self._disable_lnk(self.lnk_path),
            self._disable_task,
        ):
            try:
                fn()
            except Exception:
                ok = False
        return ok

    def get_status(self) -> AutoStartResult:
        hkcu_val = self._status_hkcu()
        if hkcu_val:
            return AutoStartResult(True, "HKCU_RUN", hkcu_val)
        if self._status_lnk(self.lnk_path):
            return AutoStartResult(True, "STARTUP_LNK", str(self.lnk_path))
        if self._status_task():
            return AutoStartResult(True, "TASK_SCHEDULER", self.task_name)
        return AutoStartResult(False, "NONE", "")


class ShutdownWatcher:
    """Dedicated hidden Win32 window that intercepts ``WM_ENDSESSION``.

    Windows excludes ``HWND_MESSAGE`` windows from session-end broadcasts, so
    ``message_only=False`` (default) uses a 0x0 hidden ``WS_EX_TOOLWINDOW``
    window to reliably receive ``WM_QUERYENDSESSION`` / ``WM_ENDSESSION``.
    Pass ``message_only=True`` only if an explicit ``HWND_MESSAGE`` parent is
    desired.
    """

    def __init__(
        self,
        on_shutdown: Callable[[], None],
        *,
        window_class: str = "WinPerfGuardShutdownWatcher",
        message_only: bool = False,
    ) -> None:
        self._on_shutdown = on_shutdown
        self._class_name = f"{window_class}_{os.getpid()}_{id(self)}"
        self._message_only = message_only
        self._hwnd: wt.HWND | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._shutdown_fired = threading.Event()
        self._wndproc_ref: object | None = None  # prevent GC of callback
        self._start_ok = False

    @property
    def hwnd(self) -> wt.HWND | None:
        return self._hwnd

    @property
    def shutdown_invoked(self) -> bool:
        return self._shutdown_fired.is_set()

    def _fire_once(self) -> None:
        if not self._shutdown_fired.is_set():
            self._shutdown_fired.set()
            try:
                self._on_shutdown()
            except Exception:
                pass

    def _run_loop(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
        user32.DefWindowProcW.restype = LRESULT
        user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
        user32.RegisterClassW.restype = wt.ATOM
        user32.CreateWindowExW.argtypes = [
            wt.DWORD,
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wt.HWND,
            wt.HMENU,
            wt.HINSTANCE,
            wt.LPVOID,
        ]
        user32.CreateWindowExW.restype = wt.HWND
        user32.GetMessageW.argtypes = [
            ctypes.POINTER(wt.MSG),
            wt.HWND,
            wt.UINT,
            wt.UINT,
        ]
        user32.GetMessageW.restype = wt.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
        user32.TranslateMessage.restype = wt.BOOL
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
        user32.DispatchMessageW.restype = LRESULT
        user32.DestroyWindow.argtypes = [wt.HWND]
        user32.DestroyWindow.restype = wt.BOOL
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.UnregisterClassW.argtypes = [wt.LPCWSTR, wt.HINSTANCE]
        user32.UnregisterClassW.restype = wt.BOOL
        kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wt.HMODULE

        def _wndproc(hwnd: wt.HWND, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_QUERYENDSESSION:
                return 1
            if msg == WM_ENDSESSION:
                if wparam:
                    self._fire_once()
                return 0
            if msg == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        self._wndproc_ref = WNDPROC(_wndproc)
        hinstance = kernel32.GetModuleHandleW(None)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinstance
        wc.lpszClassName = self._class_name

        atom = user32.RegisterClassW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        parent = HWND_MESSAGE if self._message_only else None
        ex_style = 0 if self._message_only else WS_EX_TOOLWINDOW
        style = 0 if self._message_only else WS_POPUP

        hwnd = user32.CreateWindowExW(
            ex_style,
            self._class_name,
            "WinPerfGuardShutdownWatcher",
            style,
            0,
            0,
            0,
            0,
            parent,
            None,
            hinstance,
            None,
        )
        if not hwnd:
            user32.UnregisterClassW(self._class_name, hinstance)
            self._ready.set()
            return

        self._hwnd = hwnd
        self._start_ok = True
        self._ready.set()

        msg = wt.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        self._hwnd = None
        user32.UnregisterClassW(self._class_name, hinstance)

    def start(self, timeout: float = 3.0) -> bool:
        if sys.platform != "win32":
            return False
        if self._thread is not None and self._thread.is_alive():
            return self._start_ok
        self._ready.clear()
        self._start_ok = False
        self._thread = threading.Thread(
            target=self._run_loop, name="WPG-ShutdownWatcher", daemon=True
        )
        self._thread.start()
        self._ready.wait(timeout=timeout)
        return self._start_ok

    def stop(self, timeout: float = 3.0) -> None:
        hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, WPARAM, LPARAM]
            user32.PostMessageW.restype = wt.BOOL
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            self._thread = None
