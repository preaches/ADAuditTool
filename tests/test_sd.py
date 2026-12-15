import struct
import unittest

from adsentinel.sd import (
    DS_CONTROL_ACCESS, DS_REPLICATION_GET_CHANGES_ALL, GENERIC_ALL, parse_security_descriptor,
    sid_to_string,
)
from tests.helpers import DOM, ace_bin, sd_bin, sid_bin


class SecurityDescriptorTests(unittest.TestCase):
    def test_sid_round_trip(self) -> None:
        for sid in ("S-1-5-18", "S-1-5-32-544", DOM + "-512"):
            self.assertEqual(sid_to_string(sid_bin(sid)), sid)

    def test_parses_owner_and_plain_and_object_aces(self) -> None:
        raw = sd_bin(DOM + "-512", [
            ace_bin(0, 0, GENERIC_ALL, "S-1-5-18"),
            ace_bin(5, 0x10, DS_CONTROL_ACCESS, DOM + "-1105", DS_REPLICATION_GET_CHANGES_ALL),
            ace_bin(5, 0, 0x20, "S-1-1-0", None, "bf967aba-0de6-11d0-a285-00aa003049e2"),
            ace_bin(1, 0, 0x100, "S-1-5-7"),
        ])
        sd = parse_security_descriptor(raw)
        self.assertEqual(sd.owner, DOM + "-512")
        self.assertEqual(len(sd.aces), 4)
        self.assertTrue(sd.aces[0].is_allow and sd.aces[0].object_type is None)
        self.assertEqual(sd.aces[1].object_type, DS_REPLICATION_GET_CHANGES_ALL)
        self.assertEqual(sd.aces[1].sid, DOM + "-1105")
        self.assertEqual(sd.aces[2].inherited_object_type, "bf967aba-0de6-11d0-a285-00aa003049e2")
        self.assertTrue(sd.aces[3].is_deny)

    def test_rejects_malformed_input(self) -> None:
        good = sd_bin("S-1-5-18", [ace_bin(0, 0, 1, "S-1-5-18")])
        for bad in (b"", b"\\x02" * 30, good[:-6]):
            with self.assertRaises((ValueError, struct.error)):
                parse_security_descriptor(bad)


if __name__ == "__main__":
    unittest.main()
