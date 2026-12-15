"""Verify sign-in routing with a local stand-in for the Windows API."""

import ctypes
import unittest
from unittest.mock import Mock, patch

from adsentinel.signin import OperatorSignIn
from adsentinel.transport_wldap32 import LdapError, WldapTransport, _WindowsIdentity
from adsentinel.ui_model import ScanJob, build_scan_args


class SignInTests(unittest.TestCase):
    def test_operator_names(self) -> None:
        cases = {"CORP\\Operator": ("CORP", "Operator"), "OTHER\\svc_audit": ("OTHER", "svc_audit"),
                 "operator@corp.example": ("", "operator@corp.example")}
        for name, expected in cases.items():
            signin = OperatorSignIn(name, "fixture")
            self.assertEqual(signin.account(), expected)
            signin.clear()
            with self.assertRaises(ValueError):
                signin.account()
        self.assertEqual(OperatorSignIn("operator", "x", default_domain="CORP").account(), ("CORP", "operator"))
        with patch.dict("os.environ", {"USERDOMAIN": ""}), self.assertRaises(ValueError):
            OperatorSignIn("operator", "x")
        for bad in ("\\user", "user@nodot", ""):
            with self.assertRaises(ValueError):
                OperatorSignIn(bad, "x")

    def test_bind_once_and_release_on_failure(self) -> None:
        dll = Mock()

        def connect(session, server, ldaps):
            session._dll = dll
            session._ld = 10

        def refused(handle, dn, credential, method):
            identity = ctypes.cast(credential, ctypes.POINTER(_WindowsIdentity)).contents
            self.assertEqual((identity.domain, identity.user), ("CORP", "Operator"))
            self.assertEqual(identity.password_length, 3)
            self.assertEqual(ctypes.string_at(identity.password, 6), "a\U0001f600".encode("utf-16-le"))
            return 49

        dll.ldap_bind_sW.side_effect = refused
        signin = OperatorSignIn("CORP\\Operator", "a\U0001f600")
        with patch.object(WldapTransport, "_connect", connect), self.assertRaises(LdapError):
            WldapTransport(signin=signin)
        dll.ldap_bind_sW.assert_called_once()
        dll.ldap_unbind.assert_called_once_with(10)
        signin.clear()
        self.assertFalse(any(signin.secret))

    def test_default_signin_uses_windows_session(self) -> None:
        dll = Mock()
        dll.ldap_bind_sW.return_value = 0

        def connect(session, server, ldaps):
            self.assertIsNone(server)
            self.assertFalse(ldaps)
            session._dll = dll
            session._ld = 10

        with patch.object(WldapTransport, "_connect", connect):
            with WldapTransport():
                self.assertIsNone(dll.ldap_bind_sW.call_args.args[2])

    def test_early_failure_clears_credentials(self) -> None:
        signin = OperatorSignIn("CORP\\operator", "fixture")
        job = ScanJob(build_scan_args(), signin)
        with patch("adsentinel.cli.lower_priority", side_effect=OSError("test failure")):
            job.run()
        self.assertIsNone(job.signin)
        self.assertFalse(any(signin.secret))
        self.assertEqual(job.poll()[0], "error")

    def test_worker_start_failure_consumes_credentials(self) -> None:
        signin = OperatorSignIn("CORP\\operator", "fixture")
        job = ScanJob(build_scan_args(), signin)
        with patch("threading.Thread.start", side_effect=RuntimeError("test failure")):
            job.start()
        self.assertIsNone(job.signin)
        self.assertFalse(any(signin.secret))
        with self.assertRaises(ValueError):
            signin.account()
