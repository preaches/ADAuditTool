"""v1.0 collectors: SMB negotiation, remote host collection, events, shares, graph, snapshots."""

import json
import socket
import struct
import threading
import unittest

from adsentinel.engine import run_checks
from adsentinel.events import collect as collect_events, parse_events, summarize_ldap
from adsentinel.graph import Edge, TARGET, analyse, min_cut
from adsentinel.hosts import smbproto
from adsentinel.hosts.collect import HostOptions, collect_hosts, select_targets
from adsentinel.hosts.shares import exposure
from adsentinel.snapshot import Snapshot, parse_gplink, parse_repl_value_metadata
from tests.helpers import DOM, NOW, ace_bin, computer, fresh, sd_bin


def smb2_response(mode: int, dialect: int = 0x0302) -> bytes:
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, b"\0" * 16)
    body = struct.pack("<HHHH", 65, mode, dialect, 0) + b"\0" * 57
    payload = header + body
    return struct.pack(">I", len(payload)) + payload


def smb1_response(accepted: bool) -> bytes:
    header = struct.pack("<4sBIBH12sHHHH", b"\xffSMB", 0x72, 0, 0x98, 0xC001, b"\0" * 12, 0, 0xFEFF, 0, 0)
    body = struct.pack("<BH", 1, 0 if accepted else 0xFFFF) + struct.pack("<H", 0)
    payload = header + body
    return struct.pack(">I", len(payload)) + payload


class FakeSmbServer:
    """Answers SMB2 negotiate with the given mode; SMB1 negotiate per 'smb1'."""

    def __init__(self, mode: int, smb1: bool) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.mode, self.smb1 = mode, smb1
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        for _ in range(2):
            conn, _ = self.sock.accept()
            with conn:
                head = conn.recv(4)
                data = conn.recv(struct.unpack(">I", head)[0])
                if data[:4] == b"\xfeSMB":
                    conn.sendall(smb2_response(self.mode))
                elif self.smb1:
                    conn.sendall(smb1_response(True))
                # SMB1 disabled: close without answering, like Windows does


class SmbProbeTests(unittest.TestCase):
    def test_signing_required_and_smb1_off(self) -> None:
        srv = FakeSmbServer(mode=0x03, smb1=False)
        r = smbproto.probe("127.0.0.1", srv.port, timeout=2)
        self.assertEqual((r.reachable, r.signing_required, r.smb1, r.dialect), (True, True, False, "3.0.2"))

    def test_signing_optional_and_smb1_on(self) -> None:
        srv = FakeSmbServer(mode=0x01, smb1=True)
        r = smbproto.probe("127.0.0.1", srv.port, timeout=2)
        self.assertEqual((r.signing_required, r.signing_enabled, r.smb1), (False, True, True))

    def test_request_layout(self) -> None:
        req = smbproto.smb2_negotiate_request()
        self.assertEqual(struct.unpack(">I", req[:4])[0], len(req) - 4)
        self.assertEqual(req[4:8], b"\xfeSMB")
        self.assertEqual(struct.unpack_from("<H", req, 4 + 64)[0], 36)
        self.assertEqual(len(smbproto.smb1_negotiate_request()) - 4, 32 + 3 + 12)

    def test_unreachable(self) -> None:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = smbproto.probe("127.0.0.1", port, timeout=1)
        self.assertFalse(r.reachable)
        self.assertIsNone(r.signing_required)


class FakeHostAPI:
    def __init__(self) -> None:
        self.calls = []

    def shares(self, host):
        sd = sd_bin("S-1-5-32-544", [ace_bin(0, 0, 0x1F01FF, "S-1-1-0")])
        return [{"name": "Public", "type": 0, "path": "D:\\Public", "sd": sd, "level": 502},
                {"name": "ADMIN$", "type": 0x80000000, "sd": None, "level": 502}]

    def local_admins(self, host):
        return [{"sid": DOM + "-512", "name": "CORP\\Domain Admins", "usage": 2}]

    def sessions(self, host):
        raise PermissionError("access denied")

    def registry(self, host, values, keys=()):
        self.calls.append((host, len(values), tuple(keys)))
        if keys and keys[0].endswith("Services"):
            return {}, {keys[0]: ["Spooler", "SQLAgent"]}
        got = {}
        for k, v in values:
            if v == "ObjectName":
                got[k + "|" + v] = "CORP\\svc_sql" if k.endswith("SQLAgent") else "LocalSystem"
            elif v == "Type":
                got[k + "|" + v] = 0x10
            elif v == "LmCompatibilityLevel":
                got[k + "|" + v] = 5
        return got, {k: [] for k in keys}

    def pipe_exists(self, host, pipe):
        return pipe == "spoolss"


class Identity:
    display = "CORP\\auditor"
    entered = 0

    def impersonate(self):
        import contextlib
        Identity.entered += 1
        return contextlib.nullcontext()

    def close(self):
        pass


class HostCollectionTests(unittest.TestCase):
    def test_target_selection(self) -> None:
        s = fresh()
        s.computers.append(computer("OLD", 1400, last_logon=NOW - 400 * 86400))
        s.computers.append(computer("WS1", 1401, os="Windows 11 Enterprise"))
        names = [c["sam"] for c in select_targets(s, HostOptions(scope="all"))]
        self.assertEqual(names[:2], ["DC1$", "DC2$"])              # DCs first
        self.assertNotIn("OLD$", names)
        self.assertNotIn("WS1$", [c["sam"] for c in select_targets(s, HostOptions(scope="servers"))])
        self.assertEqual(len(select_targets(s, HostOptions(scope="dcs"))), 2)

    def test_collect_with_fake_api(self) -> None:
        s = fresh()
        s.hosts = []
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(8)
        port = server.getsockname()[1]
        threading.Thread(target=lambda: [server.accept()[0].close() for _ in range(8)], daemon=True).start()
        import adsentinel.hosts.collect as hc
        orig_tcp, orig_probe = hc.tcp_open, hc.smbproto.probe
        hc.tcp_open = lambda host, p, t: True
        hc.smbproto.probe = lambda host, timeout: smbproto.SmbResult(True, False, True, "3.0.2", False)
        try:
            collect_hosts(s, FakeHostAPI(), Identity(), HostOptions(scope="servers", workers=2, adcs=False))
        finally:
            hc.tcp_open, hc.smbproto.probe = orig_tcp, orig_probe
            server.close()
        self.assertEqual(s.host_scan["targets"], 3)
        h = next(x for x in s.hosts if x["name"] == "SRV1")
        self.assertEqual(h["shares"][0]["exposure"][0]["principal"], "Everyone")
        self.assertEqual(len(h["shares"][1]["exposure"]), 0)                 # admin share ignored
        self.assertIn("sessions", h["errors"])
        self.assertEqual([x["account"] for x in h["services"]], ["CORP\\svc_sql"])
        self.assertTrue(h["pipes"]["spoolss"])
        self.assertGreaterEqual(Identity.entered, 3)                       # every worker impersonates
        findings = {f.check_id: f for f in run_checks(s).findings}
        self.assertEqual(findings["ADS-HOST-001"].status.value, "FAIL")
        self.assertEqual(findings["ADS-HOST-003"].status.value, "FAIL")
        self.assertEqual(findings["ADS-HOST-006"].status.value, "NOT_EVALUATED")


class ShareTests(unittest.TestCase):
    def test_levels(self) -> None:
        def run(sid, mask):
            return exposure({"name": "x", "type": 0, "sd": sd_bin("S-1-5-32-544", [ace_bin(0, 0, mask, sid)])}, DOM)
        self.assertEqual(run("S-1-1-0", 0x1200A9)[0]["severity"], "Low")
        self.assertEqual(run("S-1-1-0", 0x1301BF)[0]["severity"], "Critical")
        self.assertEqual(run(DOM + "-513", 0x1301BF)[0]["severity"], "High")
        self.assertEqual(run("S-1-5-7", 0x1200A9)[0]["severity"], "Critical")
        self.assertEqual(run(DOM + "-512", 0x1F01FF), [])
        self.assertEqual(exposure({"name": "print", "type": 1, "sd": None}), [])


EVENTS = """<Events><Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>2889</EventID></System>
<EventData><Data>10.0.0.5:51234</Data><Data>CORP\\scanner</Data><Data>1</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>2887</EventID></System>
<EventData><Data>3</Data><Data>12</Data></EventData></Event></Events>"""
RC4 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4769</EventID></System>
<EventData><Data Name='TargetUserName'>alice@CORP.LOCAL</Data><Data Name='ServiceName'>svc_sql</Data>
<Data Name='IpAddress'>::ffff:10.0.0.7</Data><Data Name='TicketEncryptionType'>0x17</Data></EventData></Event>"""


class EventTests(unittest.TestCase):
    def test_ldap_summary(self) -> None:
        summary = summarize_ldap(parse_events(EVENTS))
        self.assertEqual(summary["clients"][0]["client"], "10.0.0.5")
        self.assertEqual(summary["clients"][0]["kind"], "simple bind without TLS")
        self.assertEqual((summary["daily_simple"], summary["daily_unsigned"]), (3, 12))

    def test_collect_with_runner_and_errors(self) -> None:
        def runner(log, xpath):
            if "LmPackageName" in xpath:
                raise OSError("access denied")
            return RC4 if "TicketEncryptionType" in xpath else EVENTS
        data = collect_events(7, runner)
        self.assertEqual(data["rc4"][0]["client"], "10.0.0.7")
        self.assertIn("ntlmv1", data["errors"])
        s = fresh()
        s.events = data
        findings = {f.check_id: f for f in run_checks(s).findings}
        self.assertEqual(findings["ADS-READY-001"].status.value, "FAIL")
        self.assertEqual(findings["ADS-READY-002"].status.value, "NOT_EVALUATED")
        self.assertEqual(findings["ADS-READY-003"].status.value, "WARNING")


class GraphTests(unittest.TestCase):
    def test_min_cut_picks_the_shared_bottleneck(self) -> None:
        edges = [Edge("a", "host:x", "admin"), Edge("b", "host:x", "admin"), Edge("c", "host:x", "admin"),
                 Edge("host:x", TARGET, "session")]
        self.assertEqual(min_cut(edges, {"a", "b", "c"}), [Edge("host:x", TARGET, "session")])

    def test_healthy_has_no_path_and_mutation_has_one(self) -> None:
        self.assertEqual(analyse(fresh())["paths"], {})
        s = fresh()
        s.extra_groups["DnsAdmins"]["members"] = ["CN=helpdesk,OU=Staff,DC=corp,DC=local"]
        result = analyse(s)
        self.assertIn("helpdesk", result["paths"])
        self.assertEqual(len(result["cut"]), 1)


class SnapshotTests(unittest.TestCase):
    def test_round_trip_keeps_new_datasets(self) -> None:
        s = fresh()
        again = Snapshot.from_json(json.loads(json.dumps(s.to_json())))
        self.assertEqual(again.gpos[0]["sd"], s.gpos[0]["sd"])
        self.assertEqual(again.object_sds, s.object_sds)
        self.assertEqual([f.status for f in run_checks(again).findings], [f.status for f in run_checks(s).findings])

    def test_old_snapshot_marks_new_data_unavailable(self) -> None:
        data = fresh().to_json()
        data.pop("schema")
        for key in ("gpos", "ous", "object_sds", "hosts"):
            data.pop(key)
        old = Snapshot.from_json(json.loads(json.dumps(data)))
        self.assertIn("ous", old.unavailable)
        statuses = {f.check_id: f.status.value for f in run_checks(old).findings}
        self.assertEqual(statuses["ADS-ACL-007"], "NOT_EVALUATED")

    def test_skipped_module_produces_no_finding(self) -> None:
        s = fresh()
        s.skipped = ["hosts", "tls"]
        ids = {f.check_id for f in run_checks(s).findings}
        self.assertFalse(any(i.startswith(("ADS-HOST-", "ADS-NET-")) for i in ids))
        self.assertIn("ADS-KRB-001", ids)

    def test_parsers(self) -> None:
        blob = ("<DS_REPL_VALUE_META_DATA><pszAttributeName>member</pszAttributeName><pszObjectDn>CN=x,DC=c"
                "</pszObjectDn><cbData>0</cbData><ftimeDeleted>1601-01-01T00:00:00Z</ftimeDeleted>"
                "<ftimeCreated>2026-12-01T10:00:00Z</ftimeCreated></DS_REPL_VALUE_META_DATA>")
        change = parse_repl_value_metadata([blob])[0]
        self.assertEqual(change["member"], "CN=x,DC=c")
        self.assertIsNone(change["removed"])
        self.assertGreater(change["added"], 1.7e9)
        links = parse_gplink("[LDAP://cn={AAA-1},cn=policies,cn=system,DC=c;0][LDAP://cn={BBB-2},cn=p;3]")
        self.assertEqual([(l["guid"], l["disabled"], l["enforced"]) for l in links],
                         [("{AAA-1}", False, False), ("{BBB-2}", True, True)])


if __name__ == "__main__":
    unittest.main()


class ModulePipelineTests(unittest.TestCase):
    def args(self, **kw):
        import argparse
        base = dict(hosts="off", host_days=60, max_hosts=10, host_workers=2, host_timeout=1.0, tls="off",
                    event_days=0, hashfile=None, dsinternals=None, ifm_dir=None)
        base.update(kw)
        return argparse.Namespace(**base)

    def test_everything_off_is_skipped(self) -> None:
        from adsentinel.modules import run_all
        s = fresh()
        s.hosts, s.tls, s.events, s.passwords = [], [], {}, {}
        stages = []
        run_all(s, self.args(), None, lambda st, d, t, x: stages.append(st))
        self.assertEqual(set(s.skipped), {"hosts", "ca config", "web enrollment", "tls", "events", "passwords"})
        self.assertEqual(stages, ["Hosts", "TLS", "Events", "Passwords"])

    def test_hash_export_keeps_names_only(self) -> None:
        import tempfile
        from pathlib import Path
        from adsentinel.modules import run_passwords
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "h.txt"
            path.write_text("CORP\\alice:1106:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n"
                            "CORP\\da1:1105:aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c:::\n"
                            "CORP\\bob:1107:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n")
            s = fresh()
            run_passwords(s, self.args(hashfile=str(path)))
        self.assertNotIn("8846f7", json.dumps(s.passwords))
        self.assertEqual(s.passwords["groups"][0]["members"], ["alice", "da1"])
        self.assertEqual(s.passwords["empty"], ["bob"])
        findings = {f.check_id: f.status.value for f in run_checks(s).findings}
        self.assertEqual((findings["ADS-PWD-001"], findings["ADS-PWD-002"], findings["ADS-PWD-003"]),
                         ("FAIL", "FAIL", "FAIL"))


class LocalDcTests(unittest.TestCase):
    def test_product_type(self) -> None:
        from adsentinel.localhost import local_is_dc
        self.assertTrue(local_is_dc(lambda k, n: "LanmanNT"))
        self.assertFalse(local_is_dc(lambda k, n: "ServerNT"))
        self.assertFalse(local_is_dc(lambda k, n: (_ for _ in ()).throw(OSError("denied"))))
