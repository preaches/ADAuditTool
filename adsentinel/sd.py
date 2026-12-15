"""Parser for binary Windows security descriptors (self-relative format).

Pure Python, read-only. Only what the audit needs: owner, group and the DACL with
object-specific ACEs. Layout follows MS-DTYP 2.4.6 (SECURITY_DESCRIPTOR),
2.4.5 (ACL) and 2.4.4 (ACE).
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass

# Access mask bits (MS-ADTS 5.1.3.2 / MS-DTYP 2.4.3)
DS_CREATE_CHILD = 0x00000001
DS_DELETE_CHILD = 0x00000002
DS_SELF = 0x00000008
DS_READ_PROP = 0x00000010
DS_WRITE_PROP = 0x00000020
DS_CONTROL_ACCESS = 0x00000100
DELETE_RIGHT = 0x00010000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000

# ACE types
ACCESS_ALLOWED = 0x00
ACCESS_DENIED = 0x01
ACCESS_ALLOWED_OBJECT = 0x05
ACCESS_DENIED_OBJECT = 0x06
# ACE flags
INHERIT_ONLY = 0x08
INHERITED = 0x10
# Object ACE flags
OBJECT_TYPE_PRESENT = 0x1
INHERITED_OBJECT_TYPE_PRESENT = 0x2

# Well-known rights GUIDs (MS-ADTS 5.1.3.2.1)
DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
DS_REPLICATION_GET_CHANGES_FILTERED = "89e95b76-444d-4c62-991a-0facbeda640c"
SELF_MEMBERSHIP_OR_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
USER_FORCE_CHANGE_PASSWORD = "00299570-246d-11d0-a768-00aa006d1d14"


def sid_to_string(raw: bytes) -> str:
    """Convert a binary SID to its S-1-... string form."""
    if len(raw) < 8 or raw[0] != 1:
        raise ValueError("Unsupported SID revision")
    count = raw[1]
    if len(raw) < 8 + 4 * count:
        raise ValueError("Truncated SID")
    authority = int.from_bytes(raw[2:8], "big")
    subs = struct.unpack_from("<%dI" % count, raw, 8)
    return "S-1-%d" % authority + "".join("-%d" % s for s in subs)


def _sid_len(raw: bytes, offset: int) -> int:
    return 8 + 4 * raw[offset + 1]


@dataclass(frozen=True)
class Ace:
    ace_type: int
    flags: int
    mask: int
    sid: str
    object_type: str | None = None
    inherited_object_type: str | None = None

    @property
    def is_allow(self) -> bool:
        return self.ace_type in (ACCESS_ALLOWED, ACCESS_ALLOWED_OBJECT)

    @property
    def is_deny(self) -> bool:
        return self.ace_type in (ACCESS_DENIED, ACCESS_DENIED_OBJECT)

    @property
    def applies_to_object(self) -> bool:
        return not self.flags & INHERIT_ONLY


@dataclass(frozen=True)
class SecurityDescriptor:
    owner: str | None
    group: str | None
    aces: tuple[Ace, ...]
    has_dacl: bool


def parse_security_descriptor(raw: bytes) -> SecurityDescriptor:
    if len(raw) < 20 or raw[0] != 1:
        raise ValueError("Not a self-relative security descriptor")
    _rev, _sbz, control, off_owner, off_group, _off_sacl, off_dacl = struct.unpack_from(
        "<BBHIIII", raw
    )
    if not control & 0x8000:
        raise ValueError("Descriptor is not self-relative")
    owner = sid_to_string(raw[off_owner:]) if off_owner else None
    group = sid_to_string(raw[off_group:]) if off_group else None
    aces: list[Ace] = []
    if off_dacl:
        _arev, _asbz, acl_size, ace_count, _x = struct.unpack_from("<BBHHH", raw, off_dacl)
        pos = off_dacl + 8
        end = min(len(raw), off_dacl + acl_size)
        for _ in range(ace_count):
            if pos + 8 > end:
                raise ValueError("Truncated ACL")
            ace_type, flags, size = struct.unpack_from("<BBH", raw, pos)
            if size < 8 or pos + size > end:
                raise ValueError("Malformed ACE")
            mask = struct.unpack_from("<I", raw, pos + 4)[0]
            cursor = pos + 8
            obj = inh = None
            if ace_type in (ACCESS_ALLOWED_OBJECT, ACCESS_DENIED_OBJECT):
                oflags = struct.unpack_from("<I", raw, cursor)[0]
                cursor += 4
                if oflags & OBJECT_TYPE_PRESENT:
                    obj = str(uuid.UUID(bytes_le=bytes(raw[cursor:cursor + 16])))
                    cursor += 16
                if oflags & INHERITED_OBJECT_TYPE_PRESENT:
                    inh = str(uuid.UUID(bytes_le=bytes(raw[cursor:cursor + 16])))
                    cursor += 16
            if ace_type in (ACCESS_ALLOWED, ACCESS_DENIED, ACCESS_ALLOWED_OBJECT,
                            ACCESS_DENIED_OBJECT):
                aces.append(Ace(ace_type, flags, mask, sid_to_string(raw[cursor:pos + size]),
                                obj, inh))
            pos += size
    return SecurityDescriptor(owner, group, tuple(aces), bool(off_dacl))
