"""Zero-dependency Windows Named Mutex single-instance guard for Kalkan AI Desktop."""
from __future__ import annotations

import ctypes
import hashlib
import os
import sys
from ctypes import wintypes
from pathlib import Path

DEFAULT_MUTEX_NAME = "KalkanAI_Desktop_SingleInstance"
DEFAULT_WINDOW_TITLE = "Kalkan AI | Yerel SOC"

ERROR_ALREADY_EXISTS = 183
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
SW_SHOW = 5
SW_RESTORE = 9


def build_scoped_mutex_name(
    data_dir: str | Path | None = None,
    *,
    base_name: str = DEFAULT_MUTEX_NAME,
) -> str:
    """Build a session-local mutex name scoped to data_dir (Local\\KalkanAI_Desktop_<sha256_8>)."""
    if data_dir is None or not str(data_dir).strip():
        return (base_name or DEFAULT_MUTEX_NAME).strip() or DEFAULT_MUTEX_NAME
    try:
        resolved = str(Path(data_dir).resolve())
    except OSError:
        resolved = os.path.abspath(str(data_dir))
    norm = os.path.normcase(resolved).strip()
    digest8 = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:8]
    return f"Local\\KalkanAI_Desktop_{digest8}"


def _get_kernel32():
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.ReleaseMutex.argtypes = [wintypes.HANDLE]
    kernel32.ReleaseMutex.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    return kernel32


def _get_user32():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.IsIconic.restype = wintypes.BOOL
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.restype = ctypes.c_int
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int
    return user32


class SingleInstanceGuard:
    """Process-level Windows Named Mutex preventing concurrent desktop launches."""

    def __init__(
        self,
        mutex_name: str = DEFAULT_MUTEX_NAME,
        *,
        data_dir: str | Path | None = None,
    ):
        if data_dir is not None and (not mutex_name or mutex_name == DEFAULT_MUTEX_NAME):
            self.mutex_name = build_scoped_mutex_name(data_dir)
        else:
            self.mutex_name = (mutex_name or DEFAULT_MUTEX_NAME).strip() or DEFAULT_MUTEX_NAME
        self._handle: int | None = None
        self._acquired: bool = False

    @property
    def is_acquired(self) -> bool:
        return self._acquired

    def acquire(self) -> bool:
        """Acquire the named mutex. Returns False if another instance already holds it."""
        if self._acquired:
            return True
        if sys.platform != "win32":
            self._acquired = True
            return True

        kernel32 = _get_kernel32()
        handle = kernel32.CreateMutexW(None, False, self.mutex_name)
        last_error = ctypes.get_last_error()
        if not handle:
            # Fail open only if Win32 mutex creation unexpectedly failed.
            return True

        if last_error == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(handle)
            self._handle = None
            self._acquired = False
            return False

        self._handle = int(handle)
        self._acquired = True
        return True

    def release(self) -> None:
        """Release and close the owned mutex handle safely."""
        if sys.platform != "win32":
            self._acquired = False
            self._handle = None
            return

        handle = self._handle
        self._handle = None
        self._acquired = False
        if handle:
            try:
                kernel32 = _get_kernel32()
                kernel32.ReleaseMutex(handle)
                kernel32.CloseHandle(handle)
            except Exception:
                pass

    def __enter__(self) -> SingleInstanceGuard:
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


def _get_process_executable_path(pid: int) -> str | None:
    """Query the full executable path of a Windows process; returns None on access/query failure."""
    if sys.platform != "win32" or int(pid) <= 0:
        return None
    handle = None
    try:
        kernel32 = _get_kernel32()
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return None
        size = wintypes.DWORD(1024)
        buf = ctypes.create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return None
        return buf.value or None
    except Exception:
        return None
    finally:
        if handle:
            try:
                _get_kernel32().CloseHandle(handle)
            except Exception:
                pass


def _window_matches_current_executable(
    user32,
    hwnd: int,
    *,
    current_exe: str | None = None,
) -> bool:
    """Verify target window belongs to another process running the same executable (safe fallback on EACCES)."""
    win_pid = wintypes.DWORD(0)
    try:
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(win_pid))
    except Exception:
        return True
    target_pid = int(win_pid.value)
    if target_pid <= 0 or target_pid == os.getpid():
        return False
    target_exe = _get_process_executable_path(target_pid)
    if not target_exe:
        # Access denied or restricted process query: fail-safe fallback preserves legitimate focus.
        return True
    cur_exe = current_exe if current_exe is not None else sys.executable
    if not cur_exe:
        return True
    try:
        return os.path.normcase(str(Path(target_exe).resolve())) == os.path.normcase(str(Path(cur_exe).resolve()))
    except OSError:
        return os.path.normcase(os.path.abspath(target_exe)) == os.path.normcase(os.path.abspath(cur_exe))


def _find_window_by_title(user32, window_title: str, *, verify_executable: bool = True) -> int:
    hwnd = int(user32.FindWindowW(None, window_title) or 0)
    if hwnd and ((not verify_executable) or _window_matches_current_executable(user32, hwnd)):
        return hwnd

    current_pid = os.getpid()
    found_hwnd = 0

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def _enum_cb(candidate_hwnd, _lparam):
        nonlocal found_hwnd
        length = user32.GetWindowTextLengthW(candidate_hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(candidate_hwnd, buf, length + 1)
        title = buf.value
        if title == window_title or title.startswith(window_title):
            win_pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(candidate_hwnd, ctypes.byref(win_pid))
            if int(win_pid.value) != current_pid:
                if (not verify_executable) or _window_matches_current_executable(user32, int(candidate_hwnd)):
                    found_hwnd = int(candidate_hwnd)
                    return False
        return True

    try:
        user32.EnumWindows(_enum_cb, 0)
    except Exception:
        return 0
    return found_hwnd


def bring_existing_window_to_front(
    window_title: str = DEFAULT_WINDOW_TITLE,
    *,
    verify_executable: bool = True,
) -> bool:
    """Restore and focus an existing Kalkan AI desktop window if found on Windows."""
    if sys.platform != "win32":
        return False
    try:
        user32 = _get_user32()
        hwnd = _find_window_by_title(user32, window_title, verify_executable=verify_executable)
        if not hwnd:
            return False
        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, SW_RESTORE)
        else:
            user32.ShowWindow(hwnd, SW_SHOW)
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False


__all__ = [
    "DEFAULT_MUTEX_NAME",
    "DEFAULT_WINDOW_TITLE",
    "ERROR_ALREADY_EXISTS",
    "SingleInstanceGuard",
    "bring_existing_window_to_front",
    "build_scoped_mutex_name",
]
