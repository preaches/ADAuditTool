"""LDAP search transport over the Windows LDAP client (wldap32.dll).

Uses the logged-on user's credentials (SSPI Negotiate) with signing and sealing
requested. Only search entry points are bound: no function that can change
directory data is declared in this module. Loading it on a non-Windows system
fails at construction, never at import.
"""

from __future__ import annotations

import ctypes
import sys
from collections.abc import Iterator

from .ldap_reader import DirectoryEntry, SearchQuery, Value
from .signin import OperatorSignIn, wipe

LDAP_AUTH_NEGOTIATE = 0x0486
LDAP_OPT_PROTOCOL_VERSION = 0x11
LDAP_OPT_REFERRALS = 0x08
LDAP_OPT_AUTO_RECONNECT = 0x91
LDAP_OPT_SIGN = 0x95
LDAP_OPT_ENCRYPT = 0x96
LDAP_OPT_AREC_EXCLUSIVE = 0x98
LDAP_NO_RESULTS_RETURNED = 94
LDAP_MORE_RESULTS_TO_RETURN = 95
SCOPE = {"base": 0, "onelevel": 1, "subtree": 2}
SD_FLAGS_OID = "1.2.840.113556.1.4.801"
BINARY_ATTRIBUTES = frozenset({
    "objectsid", "ntsecuritydescriptor", "sidhistory", "ms-ds-creatorsid",
    "msds-allowedtoactonbehalfofotheridentity", "msds-keycredentiallink",
    "securityidentifier", "msds-groupmsamembership",
})


class LdapError(RuntimeError):
    def __init__(self, code: int, where: str) -> None:
        super().__init__("LDAP error %d during %s" % (code, where))
        self.code = code


class _Berval(ctypes.Structure):
    _fields_ = [("bv_len", ctypes.c_ulong), ("bv_val", ctypes.c_void_p)]


class _Control(ctypes.Structure):
    _fields_ = [("ldctl_oid", ctypes.c_wchar_p), ("ldctl_value", _Berval),
                ("ldctl_iscritical", ctypes.c_ubyte)]


class _Timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


def _sd_control(flags: int) -> _Control:
    # BER: SEQUENCE { INTEGER flags }
    der = bytes([0x30, 0x03, 0x02, 0x01, flags])
    buffer = ctypes.create_string_buffer(der, len(der))
    control = _Control(SD_FLAGS_OID, _Berval(len(der), ctypes.cast(buffer, ctypes.c_void_p)), 1)
    control._keepalive = buffer  # type: ignore[attr-defined]
    return control


class _WindowsIdentity(ctypes.Structure):
    """SEC_WINNT_AUTH_IDENTITY_W lengths are measured in UTF-16 code units."""

    _fields_ = [
        ("user", ctypes.c_wchar_p), ("user_length", ctypes.c_uint32),
        ("domain", ctypes.c_wchar_p), ("domain_length", ctypes.c_uint32),
        ("password", ctypes.c_void_p), ("password_length", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


class WldapTransport:
    def __init__(self, server: str | None = None, *, ldaps: bool = False,
                 signin: OperatorSignIn | None = None) -> None:
        """Bind with the current Windows session, or with the operator's typed account.
        Negotiate picks Kerberos when the DC is reached by name. The password buffer is
        wiped right after the bind; the caller clears the sign-in when the scan ends."""
        self._ld = None
        secret = None
        try:
            account = signin.account() if signin else None
            self._connect(server, ldaps)
            identity = None
            if signin and account:
                domain, user = account
                secret = signin.wide_password()
                identity = _WindowsIdentity(
                    user, len(user.encode("utf-16-le")) // 2,
                    domain or None, len(domain.encode("utf-16-le")) // 2,
                    ctypes.addressof(secret), len(signin.secret) // 2, 2,
                )
            credential = ctypes.byref(identity) if identity is not None else None
            rc = self._dll.ldap_bind_sW(self._ld, None, credential, LDAP_AUTH_NEGOTIATE)
            if rc:
                raise LdapError(rc, "sign-in (check username and password)")
        except BaseException:
            self.close()
            raise
        finally:
            if secret is not None:
                wipe(secret)

    def _connect(self, server: str | None, ldaps: bool) -> None:
        if sys.platform != "win32":
            raise OSError("The Windows LDAP client is only available on Windows")
        self._dll = ctypes.WinDLL("wldap32", use_last_error=True)
        self._declare()
        port = 636 if ldaps else 389
        init = self._dll.ldap_sslinitW if ldaps else self._dll.ldap_initW
        args = (server, port, 1) if ldaps else (server, port)
        self._ld = init(*args)
        if not self._ld:
            raise OSError("Could not create LDAP session")
        self._set(LDAP_OPT_PROTOCOL_VERSION, 3)
        self._set(LDAP_OPT_REFERRALS, 0)
        self._set(LDAP_OPT_AUTO_RECONNECT, 0)
        if server:
            self._set(LDAP_OPT_AREC_EXCLUSIVE, 1)
        if not ldaps:  # request signing and sealing on plain LDAP
            self._set(LDAP_OPT_SIGN, 1)
            self._set(LDAP_OPT_ENCRYPT, 1)
        timeout = _Timeval(10, 0)
        rc = self._dll.ldap_connect(self._ld, ctypes.byref(timeout))
        if rc:
            raise LdapError(rc, "connect")

    def _declare(self) -> None:
        d, c = self._dll, ctypes
        vp, ul, wp = c.c_void_p, c.c_ulong, c.c_wchar_p
        d.ldap_initW.restype = vp
        d.ldap_initW.argtypes = [wp, ul]
        d.ldap_sslinitW.restype = vp
        d.ldap_sslinitW.argtypes = [wp, ul, c.c_int]
        d.ldap_set_optionW.restype = ul
        d.ldap_set_optionW.argtypes = [vp, c.c_int, vp]
        d.ldap_connect.restype = ul
        d.ldap_connect.argtypes = [vp, vp]
        d.ldap_bind_sW.restype = ul
        d.ldap_bind_sW.argtypes = [vp, wp, vp, ul]
        d.ldap_search_init_pageW.restype = vp
        d.ldap_search_init_pageW.argtypes = [vp, wp, ul, wp, vp, ul, vp, vp, ul, ul, vp]
        d.ldap_get_next_page_s.restype = ul
        d.ldap_get_next_page_s.argtypes = [vp, vp, vp, ul, c.POINTER(ul), c.POINTER(vp)]
        d.ldap_search_abandon_page.restype = ul
        d.ldap_search_abandon_page.argtypes = [vp, vp]
        d.ldap_first_entry.restype = vp
        d.ldap_first_entry.argtypes = [vp, vp]
        d.ldap_next_entry.restype = vp
        d.ldap_next_entry.argtypes = [vp, vp]
        d.ldap_get_dnW.restype = vp
        d.ldap_get_dnW.argtypes = [vp, vp]
        d.ldap_first_attributeW.restype = vp
        d.ldap_first_attributeW.argtypes = [vp, vp, c.POINTER(vp)]
        d.ldap_next_attributeW.restype = vp
        d.ldap_next_attributeW.argtypes = [vp, vp, vp]
        d.ldap_get_values_lenW.restype = vp
        d.ldap_get_values_lenW.argtypes = [vp, vp, vp]
        d.ldap_value_free_len.restype = ul
        d.ldap_value_free_len.argtypes = [vp]
        d.ldap_msgfree.restype = ul
        d.ldap_msgfree.argtypes = [vp]
        d.ldap_memfreeW.restype = None
        d.ldap_memfreeW.argtypes = [vp]
        d.ldap_unbind.restype = ul
        d.ldap_unbind.argtypes = [vp]

    def _set(self, option: int, value: int) -> None:
        version = ctypes.c_ulong(value)
        parameter = ctypes.byref(version) if option == LDAP_OPT_PROTOCOL_VERSION else ctypes.c_void_p(value)
        rc = self._dll.ldap_set_optionW(self._ld, option, parameter)
        if rc:
            raise LdapError(rc, "setting session option %d" % option)

    def close(self) -> None:
        if self._ld:
            self._dll.ldap_unbind(self._ld)
            self._ld = None

    def __enter__(self) -> "WldapTransport":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def pages(
        self, query: SearchQuery, *, page_size: int, timeout: float
    ) -> Iterator[tuple[DirectoryEntry, ...]]:
        c, d = ctypes, self._dll
        names = list(query.attributes)
        attrs = (c.c_wchar_p * (len(names) + 1))(*names, None)
        controls = None
        if query.sd_flags is not None:
            control = _sd_control(query.sd_flags)
            pointers = (c.POINTER(_Control) * 2)(c.pointer(control), None)
            controls = c.cast(pointers, c.c_void_p)
            keepalive = (control, pointers)  # noqa: F841 - keep buffers alive
        search = d.ldap_search_init_pageW(
            self._ld, query.base_dn, SCOPE[query.scope], query.filter,
            c.cast(attrs, c.c_void_p), 0, controls, None, int(timeout), 0, None,
        )
        if not search:
            raise LdapError(c.get_last_error(), "search init")
        tv = _Timeval(int(timeout), 0)
        try:
            while True:
                result = c.c_void_p()
                total = c.c_ulong()
                rc = d.ldap_get_next_page_s(
                    self._ld, search, c.byref(tv), page_size, c.byref(total), c.byref(result)
                )
                if rc == LDAP_NO_RESULTS_RETURNED:
                    return
                if rc not in (0, LDAP_MORE_RESULTS_TO_RETURN):
                    raise LdapError(rc, "search page")
                try:
                    page = tuple(self._entries(result))
                finally:
                    d.ldap_msgfree(result)
                if page:
                    yield page
        finally:
            d.ldap_search_abandon_page(self._ld, search)

    def _entries(self, result: ctypes.c_void_p) -> Iterator[DirectoryEntry]:
        c, d = ctypes, self._dll
        entry = d.ldap_first_entry(self._ld, result)
        while entry:
            dn_ptr = d.ldap_get_dnW(self._ld, entry)
            dn = c.wstring_at(dn_ptr) if dn_ptr else ""
            if dn_ptr:
                d.ldap_memfreeW(dn_ptr)
            attributes: dict[str, tuple[Value, ...]] = {}
            ber = c.c_void_p()
            attr = d.ldap_first_attributeW(self._ld, entry, c.byref(ber))
            while attr:
                name = c.wstring_at(attr)
                values = d.ldap_get_values_lenW(self._ld, entry, attr)
                if values:
                    attributes[name] = self._decode(name, values)
                    d.ldap_value_free_len(values)
                d.ldap_memfreeW(attr)
                attr = d.ldap_next_attributeW(self._ld, entry, ber)
            yield DirectoryEntry(dn, attributes)
            entry = d.ldap_next_entry(self._ld, entry)

    @staticmethod
    def _decode(name: str, values: int) -> tuple[Value, ...]:
        c = ctypes
        array = c.cast(values, c.POINTER(c.POINTER(_Berval)))
        out: list[Value] = []
        index = 0
        while array[index]:
            bv = array[index].contents
            raw = c.string_at(bv.bv_val, bv.bv_len) if bv.bv_val else b""
            binary = name.split(";")[0].lower() in BINARY_ATTRIBUTES
            out.append(raw if binary else raw.decode("utf-8", "replace"))
            index += 1
        return tuple(out)
