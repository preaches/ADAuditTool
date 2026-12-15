"""Operator credentials for one scan.

The operator types a domain account (``DOMAIN\\user``, ``user@corp.example`` or just ``user``)
and its password. The same credentials are used for

* the LDAP bind (Negotiate, so Kerberos is chosen whenever the DC is reached by name), and
* a network-only logon token (like ``runas /netonly``) that the remote host module
  impersonates while it talks to servers and clients.

The password is held in a mutable UTF-16 buffer, never in arguments, logs, reports or
exception text, and is overwritten by ``clear()`` when the scan ends.
"""

from __future__ import annotations

import ctypes
import os
import sys


def windows_name(name_format: int) -> str:
    if sys.platform != "win32":
        raise OSError("Windows sign-in requires Windows.")
    get_name = ctypes.WinDLL("secur32", use_last_error=True).GetUserNameExW
    get_name.argtypes = [ctypes.c_int, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong)]
    get_name.restype = ctypes.c_ubyte
    length = ctypes.c_ulong(1024)
    name = ctypes.create_unicode_buffer(length.value)
    if not get_name(name_format, name, ctypes.byref(length)):
        raise ctypes.WinError(ctypes.get_last_error())
    return name.value


def split_account(username: str, default_domain: str = "") -> tuple[str, str]:
    """Return (domain, user). For a UPN the domain is empty and the user is the full UPN,
    which is what both SEC_WINNT_AUTH_IDENTITY and LogonUserW expect."""
    name = username.strip()
    if "\\" in name:
        domain, _, user = name.partition("\\")
        if not domain or not user:
            raise ValueError("Use DOMAIN\\user, user@domain or user.")
        return domain, user
    if "@" in name:
        user, _, realm = name.partition("@")
        if not user or "." not in realm:
            raise ValueError("A UPN looks like user@corp.example.")
        return "", name
    domain = default_domain or os.environ.get("USERDOMAIN", "")
    if not domain:
        raise ValueError("Add the domain: DOMAIN\\user or user@domain.")
    return domain, name


class OperatorSignIn:
    """Keep the password out of scan arguments, logs and exception messages."""

    def __init__(self, username: str, password: str, default_domain: str = "") -> None:
        self.username = username.strip()
        if not self.username or not password or "\0" in username or "\0" in password:
            raise ValueError("Enter both username and password, or leave both blank to use "
                             "your current Windows session.")
        self.domain, self.user = split_account(self.username, default_domain)
        self.secret = bytearray(password, "utf-16-le")
        self._cleared = False

    @property
    def display(self) -> str:
        return self.user if not self.domain else "%s\\%s" % (self.domain, self.user)

    def account(self) -> tuple[str, str]:
        if self._cleared:
            raise ValueError("Enter your password again for a new scan.")
        return self.domain, self.user

    def wide_password(self) -> ctypes.Array:
        """A NUL-terminated UTF-16 copy for Win32 calls. Callers overwrite it after use."""
        if self._cleared:
            raise ValueError("Enter your password again for a new scan.")
        buffer = (ctypes.c_ubyte * (len(self.secret) + 2))()
        ctypes.memmove(buffer, bytes(self.secret), len(self.secret))
        return buffer

    def clear(self) -> None:
        self._cleared = True
        self.secret[:] = bytes(len(self.secret))


def wipe(buffer: ctypes.Array) -> None:
    ctypes.memset(buffer, 0, ctypes.sizeof(buffer))
