"""Read-only Win32 calls against remote hosts (Windows only, ctypes, no extra packages).

Every function here only *reads*:

* NetShareEnum (level 502, falling back to 1)  - share list and share permissions
* NetLocalGroupGetMembers (level 2)            - members of the local Administrators group
* NetWkstaUserEnum (level 1) / NetSessionEnum  - who is logged on (credential exposure)
* RegConnectRegistryW + RegOpenKeyExW(KEY_READ) - hardening values, services, CA settings
* WaitNamedPipeW                               - does a named pipe exist (Spooler, WebClient)

The calls run on the worker thread that impersonates the operator's network logon, so they
authenticate with the typed credentials (Kerberos by FQDN).
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any

ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5
ERROR_MORE_DATA = 234
ERROR_SEM_TIMEOUT = 121
ERROR_FILE_NOT_FOUND = 2
MAX_PREFERRED_LENGTH = 0xFFFFFFFF
# HKEY constants are sign-extended pointers: (HKEY)(LONG)0x80000002 = 0xFFFFFFFF80000002 on x64.
HKEY_LOCAL_MACHINE = 0x80000002 - (1 << 32)
KEY_READ = 0x20019
KEY_WOW64_64KEY = 0x0100
REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD, REG_MULTI_SZ, REG_QWORD = 1, 2, 3, 4, 7, 11


class WinApiError(OSError):
    def __init__(self, code: int, where: str) -> None:
        super().__init__("%s failed with error %d%s" % (
            where, code, " (access denied)" if code == ERROR_ACCESS_DENIED else ""))
        self.code = code


def _unc(host: str) -> str:
    return host if host.startswith("\\\\") else "\\\\" + host


class WindowsHostAPI:
    """Concrete implementation. Tests use a fake with the same method names."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("Remote host collection requires Windows.")
        from ctypes import wintypes as w
        self.w = w
        self.netapi = ctypes.WinDLL("netapi32", use_last_error=True)
        self.advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        vp, dw = ctypes.c_void_p, w.DWORD
        n = self.netapi
        n.NetShareEnum.argtypes = [w.LPCWSTR, dw, ctypes.POINTER(vp), dw, ctypes.POINTER(dw),
                                   ctypes.POINTER(dw), ctypes.POINTER(dw)]
        n.NetShareEnum.restype = dw
        n.NetLocalGroupGetMembers.argtypes = [w.LPCWSTR, w.LPCWSTR, dw, ctypes.POINTER(vp), dw,
                                              ctypes.POINTER(dw), ctypes.POINTER(dw),
                                              ctypes.POINTER(ctypes.c_size_t)]
        n.NetLocalGroupGetMembers.restype = dw
        n.NetWkstaUserEnum.argtypes = [w.LPCWSTR, dw, ctypes.POINTER(vp), dw, ctypes.POINTER(dw),
                                       ctypes.POINTER(dw), ctypes.POINTER(dw)]
        n.NetWkstaUserEnum.restype = dw
        n.NetSessionEnum.argtypes = [w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, dw, ctypes.POINTER(vp), dw,
                                     ctypes.POINTER(dw), ctypes.POINTER(dw), ctypes.POINTER(dw)]
        n.NetSessionEnum.restype = dw
        n.NetApiBufferFree.argtypes = [vp]
        a = self.advapi
        a.GetSecurityDescriptorLength.argtypes = [vp]
        a.GetSecurityDescriptorLength.restype = dw
        a.ConvertSidToStringSidW.argtypes = [vp, ctypes.POINTER(w.LPWSTR)]
        a.ConvertSidToStringSidW.restype = w.BOOL
        a.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, ctypes.POINTER(vp)]
        a.ConvertStringSidToSidW.restype = w.BOOL
        a.LookupAccountSidW.argtypes = [w.LPCWSTR, vp, w.LPWSTR, ctypes.POINTER(dw), w.LPWSTR,
                                        ctypes.POINTER(dw), ctypes.POINTER(dw)]
        a.LookupAccountSidW.restype = w.BOOL
        a.RegConnectRegistryW.argtypes = [w.LPCWSTR, vp, ctypes.POINTER(vp)]
        a.RegConnectRegistryW.restype = ctypes.c_long
        a.RegOpenKeyExW.argtypes = [vp, w.LPCWSTR, dw, dw, ctypes.POINTER(vp)]
        a.RegOpenKeyExW.restype = ctypes.c_long
        a.RegQueryValueExW.argtypes = [vp, w.LPCWSTR, ctypes.POINTER(dw), ctypes.POINTER(dw), vp,
                                       ctypes.POINTER(dw)]
        a.RegQueryValueExW.restype = ctypes.c_long
        a.RegEnumKeyExW.argtypes = [vp, dw, w.LPWSTR, ctypes.POINTER(dw), vp, vp, vp, vp]
        a.RegEnumKeyExW.restype = ctypes.c_long
        a.RegCloseKey.argtypes = [vp]
        self.kernel.LocalFree.argtypes = [vp]
        self.kernel.WaitNamedPipeW.argtypes = [w.LPCWSTR, dw]
        self.kernel.WaitNamedPipeW.restype = w.BOOL

    # ---- shares ------------------------------------------------------------------------
    def shares(self, host: str) -> list[dict[str, Any]]:
        w = self.w

        class SHARE_INFO_502(ctypes.Structure):
            _fields_ = [("netname", w.LPWSTR), ("type", w.DWORD), ("remark", w.LPWSTR),
                        ("permissions", w.DWORD), ("max_uses", w.DWORD), ("current_uses", w.DWORD),
                        ("path", w.LPWSTR), ("passwd", w.LPWSTR), ("reserved", w.DWORD),
                        ("sd", ctypes.c_void_p)]

        class SHARE_INFO_1(ctypes.Structure):
            _fields_ = [("netname", w.LPWSTR), ("type", w.DWORD), ("remark", w.LPWSTR)]

        out: list[dict[str, Any]] = []
        for level, struct_type in ((502, SHARE_INFO_502), (1, SHARE_INFO_1)):
            buf, read, total, resume = ctypes.c_void_p(), w.DWORD(), w.DWORD(), w.DWORD()
            rc = self.netapi.NetShareEnum(_unc(host), level, ctypes.byref(buf), MAX_PREFERRED_LENGTH,
                                          ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
            if rc == ERROR_ACCESS_DENIED and level == 502:
                continue
            if rc not in (ERROR_SUCCESS, ERROR_MORE_DATA):
                raise WinApiError(rc, "NetShareEnum")
            try:
                if read.value:
                    items = ctypes.cast(buf, ctypes.POINTER(struct_type * read.value)).contents
                    for item in items:
                        sd = None
                        if level == 502 and item.sd:
                            length = self.advapi.GetSecurityDescriptorLength(item.sd)
                            sd = ctypes.string_at(item.sd, length)
                        out.append({"name": item.netname or "", "type": item.type,
                                    "remark": item.remark or "",
                                    "path": getattr(item, "path", "") or "", "sd": sd,
                                    "level": level})
            finally:
                if buf:
                    self.netapi.NetApiBufferFree(buf)
            return out
        return out

    # ---- local Administrators ---------------------------------------------------------------
    def local_admins(self, host: str) -> list[dict[str, Any]]:
        w = self.w
        group = self._lookup_sid(host, "S-1-5-32-544")[1] or "Administrators"

        class MEMBERS_INFO_2(ctypes.Structure):
            _fields_ = [("sid", ctypes.c_void_p), ("usage", w.DWORD), ("name", w.LPWSTR)]

        buf, read, total = ctypes.c_void_p(), w.DWORD(), w.DWORD()
        resume = ctypes.c_size_t(0)
        rc = self.netapi.NetLocalGroupGetMembers(_unc(host), group, 2, ctypes.byref(buf),
                                                 MAX_PREFERRED_LENGTH, ctypes.byref(read),
                                                 ctypes.byref(total), ctypes.byref(resume))
        if rc not in (ERROR_SUCCESS, ERROR_MORE_DATA):
            raise WinApiError(rc, "NetLocalGroupGetMembers")
        out = []
        try:
            if read.value:
                for item in ctypes.cast(buf, ctypes.POINTER(MEMBERS_INFO_2 * read.value)).contents:
                    out.append({"sid": self._sid_string(item.sid), "name": item.name or "",
                                "usage": int(item.usage)})
        finally:
            if buf:
                self.netapi.NetApiBufferFree(buf)
        return out

    def _sid_string(self, psid: int) -> str:
        text = self.w.LPWSTR()
        if not psid or not self.advapi.ConvertSidToStringSidW(psid, ctypes.byref(text)):
            return ""
        try:
            return text.value or ""
        finally:
            self.kernel.LocalFree(ctypes.cast(text, ctypes.c_void_p))

    def _lookup_sid(self, host: str, sid: str) -> tuple[str, str]:
        w = self.w
        psid = ctypes.c_void_p()
        if not self.advapi.ConvertStringSidToSidW(sid, ctypes.byref(psid)):
            return "", ""
        try:
            name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
            nlen, dlen, use = w.DWORD(256), w.DWORD(256), w.DWORD()
            if not self.advapi.LookupAccountSidW(_unc(host), psid, name, ctypes.byref(nlen), domain,
                                                 ctypes.byref(dlen), ctypes.byref(use)):
                return "", ""
            return domain.value, name.value
        finally:
            self.kernel.LocalFree(psid)

    # ---- logged-on users ----------------------------------------------------------------------
    def sessions(self, host: str) -> list[dict[str, str]]:
        w = self.w

        class WKSTA_USER_INFO_1(ctypes.Structure):
            _fields_ = [("username", w.LPWSTR), ("logon_domain", w.LPWSTR),
                        ("oth_domains", w.LPWSTR), ("logon_server", w.LPWSTR)]

        buf, read, total, resume = ctypes.c_void_p(), w.DWORD(), w.DWORD(), w.DWORD()
        rc = self.netapi.NetWkstaUserEnum(_unc(host), 1, ctypes.byref(buf), MAX_PREFERRED_LENGTH,
                                          ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
        if rc not in (ERROR_SUCCESS, ERROR_MORE_DATA):
            raise WinApiError(rc, "NetWkstaUserEnum")
        out, seen = [], set()
        try:
            if read.value:
                for item in ctypes.cast(buf, ctypes.POINTER(WKSTA_USER_INFO_1 * read.value)).contents:
                    user = item.username or ""
                    if not user or user.endswith("$"):
                        continue
                    key = ((item.logon_domain or "").upper(), user.lower())
                    if key not in seen:
                        seen |= {key}
                        out.append({"domain": item.logon_domain or "", "user": user})
        finally:
            if buf:
                self.netapi.NetApiBufferFree(buf)
        return out

    # ---- registry -----------------------------------------------------------------------------
    def registry(self, host: str, values: list[tuple[str, str]],
                 enumerate_keys: list[str] = ()) -> tuple[dict[str, Any], dict[str, list[str]]]:
        """Read values and list subkeys from HKLM on ``host`` (needs the RemoteRegistry service)."""
        root = ctypes.c_void_p()
        rc = self.advapi.RegConnectRegistryW(_unc(host), ctypes.c_void_p(HKEY_LOCAL_MACHINE),
                                             ctypes.byref(root))
        if rc:
            raise WinApiError(rc, "RegConnectRegistry")
        try:
            got = {"%s|%s" % (k, v): self._value(root, k, v) for k, v in values}
            keys = {k: self._subkeys(root, k) for k in enumerate_keys}
            return got, keys
        finally:
            self.advapi.RegCloseKey(root)

    def _open(self, root, key: str):
        handle = ctypes.c_void_p()
        rc = self.advapi.RegOpenKeyExW(root, key, 0, KEY_READ | KEY_WOW64_64KEY, ctypes.byref(handle))
        return handle if rc == 0 else None

    def _value(self, root, key: str, name: str) -> Any:
        w = self.w
        handle = self._open(root, key)
        if handle is None:
            return None
        try:
            kind, size = w.DWORD(), w.DWORD(0)
            if self.advapi.RegQueryValueExW(handle, name, None, ctypes.byref(kind), None, ctypes.byref(size)):
                return None
            data = ctypes.create_string_buffer(max(size.value, 1))
            if self.advapi.RegQueryValueExW(handle, name, None, ctypes.byref(kind), data, ctypes.byref(size)):
                return None
            raw = data.raw[:size.value]
            if kind.value == REG_DWORD:
                return int.from_bytes(raw[:4], "little")
            if kind.value == REG_QWORD:
                return int.from_bytes(raw[:8], "little")
            if kind.value in (REG_SZ, REG_EXPAND_SZ):
                return raw.decode("utf-16-le", "replace").rstrip("\0")
            if kind.value == REG_MULTI_SZ:
                return [x for x in raw.decode("utf-16-le", "replace").split("\0") if x]
            return raw.hex()          # REG_BINARY etc.: hex text, JSON-safe
        finally:
            self.advapi.RegCloseKey(handle)

    def _subkeys(self, root, key: str, limit: int = 2000) -> list[str]:
        handle = self._open(root, key)
        if handle is None:
            return []
        out = []
        try:
            for index in range(limit):
                name, size = ctypes.create_unicode_buffer(256), self.w.DWORD(256)
                if self.advapi.RegEnumKeyExW(handle, index, name, ctypes.byref(size), None, None, None, None):
                    break
                out.append(name.value)
        finally:
            self.advapi.RegCloseKey(handle)
        return out

    # ---- named pipes ----------------------------------------------------------------------------
    def pipe_exists(self, host: str, pipe: str) -> bool | None:
        path = "%s\\pipe\\%s" % (_unc(host), pipe)
        if self.kernel.WaitNamedPipeW(path, 200):
            return True
        code = ctypes.get_last_error()
        if code == ERROR_SEM_TIMEOUT:
            return True                       # exists but busy
        if code in (ERROR_FILE_NOT_FOUND, 53, 67):  # not found / bad network path / bad name
            return False if code == ERROR_FILE_NOT_FOUND else None
        return None
