"""Network identity for remote host collection.

``LogonUserW`` with ``LOGON32_LOGON_NEW_CREDENTIALS`` creates a token that keeps the local
identity but uses the operator's domain credentials for every outbound connection, exactly
like ``runas /netonly``. Each worker thread impersonates the token, so SMB, RPC (NetAPI,
remote registry) and named-pipe calls authenticate as the operator. Hosts are addressed by
FQDN, so Negotiate selects Kerberos; NTLM is only the fallback Windows itself chooses.

Nothing is validated locally by this logon type: the LDAP bind runs first and rejects a
wrong password before any host is touched.
"""

from __future__ import annotations

import contextlib
import ctypes
import sys
from collections.abc import Iterator

from ..signin import OperatorSignIn, wipe

LOGON32_LOGON_NEW_CREDENTIALS = 9
LOGON32_PROVIDER_WINNT50 = 3


class NetworkLogon:
    def __init__(self, signin: OperatorSignIn) -> None:
        if sys.platform != "win32":
            raise OSError("Remote host collection requires Windows.")
        from ctypes import wintypes
        self._advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self._kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self._advapi.LogonUserW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
                                            wintypes.DWORD, wintypes.DWORD,
                                            ctypes.POINTER(wintypes.HANDLE)]
        self._advapi.LogonUserW.restype = wintypes.BOOL
        self._advapi.ImpersonateLoggedOnUser.argtypes = [wintypes.HANDLE]
        self._advapi.ImpersonateLoggedOnUser.restype = wintypes.BOOL
        self._advapi.RevertToSelf.argtypes = []
        self._advapi.RevertToSelf.restype = wintypes.BOOL
        self._kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        domain, user = signin.account()
        self.display = signin.display
        self.token = wintypes.HANDLE()
        secret = signin.wide_password()
        try:
            ok = self._advapi.LogonUserW(user, domain or None, ctypes.addressof(secret),
                                         LOGON32_LOGON_NEW_CREDENTIALS, LOGON32_PROVIDER_WINNT50,
                                         ctypes.byref(self.token))
        finally:
            wipe(secret)
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    @contextlib.contextmanager
    def impersonate(self) -> Iterator[None]:
        if not self._advapi.ImpersonateLoggedOnUser(self.token):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield
        finally:
            self._advapi.RevertToSelf()

    def close(self) -> None:
        if self.token:
            self._kernel.CloseHandle(self.token)
            self.token = type(self.token)()


class CurrentSession:
    """Use the identity of the logged-on Windows session (no typed credentials)."""

    display = "current Windows session"

    @contextlib.contextmanager
    def impersonate(self) -> Iterator[None]:
        yield

    def close(self) -> None:
        pass
