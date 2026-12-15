"""Unauthenticated SMB negotiation probes (pure standard library).

Only the NEGOTIATE exchange is performed: no session is set up, nothing is authenticated
and the connection is closed right after the server's answer. This is enough to learn

* whether the server *requires* SMB signing (SMB2 SecurityMode bit 0x2), which decides if
  the host is an NTLM relay target, and
* whether the server still accepts the SMB1 dialect "NT LM 0.12".

Layouts: MS-SMB2 2.2.3 / 2.2.4 (NEGOTIATE), MS-CIFS 2.2.4.52 (SMB_COM_NEGOTIATE).
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass

DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)
DIALECT_NAMES = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1",
                 0x02FF: "2.???"}
SIGNING_ENABLED = 0x01
SIGNING_REQUIRED = 0x02


@dataclass
class SmbResult:
    reachable: bool = False
    signing_required: bool | None = None
    signing_enabled: bool | None = None
    dialect: str = ""
    smb1: bool | None = None
    error: str = ""


def _netbios(payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + payload


def smb2_negotiate_request() -> bytes:
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 0, 0, 0, 0xFEFF, 0, 0,
                         b"\0" * 16)
    body = struct.pack("<HHHHI16sQ", 36, len(DIALECTS), SIGNING_ENABLED, 0, 0, os.urandom(16), 0)
    body += b"".join(struct.pack("<H", d) for d in DIALECTS)
    return _netbios(header + body)


def smb1_negotiate_request() -> bytes:
    header = struct.pack("<4sBIBH12sHHHH", b"\xffSMB", 0x72, 0, 0x18, 0xC001, b"\0" * 12, 0,
                         0xFEFF, 0, 0)
    dialects = b"\x02NT LM 0.12\x00"
    return _netbios(header + struct.pack("<BH", 0, len(dialects)) + dialects)


def parse_smb2_negotiate(data: bytes) -> tuple[int, int]:
    """Return (security_mode, dialect) from a NetBIOS-framed SMB2 NEGOTIATE response."""
    if len(data) < 4 + 64 + 6 or data[4:8] != b"\xfeSMB":
        raise ValueError("Not an SMB2 response")
    status = struct.unpack_from("<I", data, 4 + 8)[0]
    if status != 0:
        raise ValueError("SMB2 negotiate failed with status 0x%08x" % status)
    size, mode, dialect = struct.unpack_from("<HHH", data, 4 + 64)
    if size != 65:
        raise ValueError("Unexpected SMB2 negotiate response size")
    return mode, dialect


def parse_smb1_negotiate(data: bytes) -> bool:
    """True when the server accepted the SMB1 dialect."""
    if len(data) < 4 + 32 + 3 or data[4:8] != b"\xffSMB" or data[8] != 0x72:
        return False
    status = struct.unpack_from("<I", data, 9)[0]
    word_count = data[36]
    if status != 0 or word_count == 0:
        return False
    index = struct.unpack_from("<H", data, 37)[0]
    return index != 0xFFFF


def _exchange(connect: Callable[[], socket.socket], request: bytes, timeout: float) -> bytes:
    sock = connect()
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
        head = _recv_exact(sock, 4)
        length = struct.unpack(">I", head)[0] & 0x00FFFFFF
        if length > 65536:
            raise ValueError("Oversized SMB response")
        return head + _recv_exact(sock, length)
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed by the server")
        data += chunk
    return data


def probe(host: str, port: int = 445, timeout: float = 4.0,
          connect: Callable[[], socket.socket] | None = None) -> SmbResult:
    result = SmbResult()
    opener = connect or (lambda: socket.create_connection((host, port), timeout=timeout))
    try:
        mode, dialect = parse_smb2_negotiate(_exchange(opener, smb2_negotiate_request(), timeout))
        result.reachable = True
        result.signing_enabled = bool(mode & SIGNING_ENABLED)
        result.signing_required = bool(mode & SIGNING_REQUIRED)
        result.dialect = DIALECT_NAMES.get(dialect, "0x%04x" % dialect)
    except (OSError, ValueError) as exc:
        result.error = "SMB2: %s" % exc
    try:
        data = _exchange(opener, smb1_negotiate_request(), timeout)
        result.reachable = True
        result.smb1 = parse_smb1_negotiate(data)
    except ConnectionError:
        result.smb1 = False if result.reachable else None     # server dropped SMB1: disabled
    except (OSError, ValueError) as exc:
        if result.reachable:
            result.smb1 = False
        else:
            result.error = (result.error + "; " if result.error else "") + "SMB1: %s" % exc
    return result
