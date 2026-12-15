"""Raw TLS prober — pure standard library.

Why raw sockets instead of Python's ssl module: the host OpenSSL refuses to even
offer RC4/3DES/export suites or SSLv3/TLS1.0, so a tool built on ssl literally
cannot test whether a *remote* server still accepts them. We craft ClientHello
records ourselves, offer any suite by its 2-byte id, and read the server's
choice. This is how testssl.sh / sslyze enumerate ciphers.

Capabilities:
  * enumerate supported protocol versions (SSLv3..TLS1.3)
  * enumerate accepted cipher suites per version
  * detect the Encrypt-then-MAC extension (needed for BSI CBC classification)
  * read the server certificate from the TLS<=1.2 handshake (key size, validity,
    signature algorithm) — including behind an RDP (3389) negotiation preamble
"""
from __future__ import annotations

import os
import socket
import ssl
import struct
from dataclasses import dataclass, field

from .ciphers import CIPHER_SUITES

# version wire ids
SSL3 = 0x0300
TLS10 = 0x0301
TLS11 = 0x0302
TLS12 = 0x0303
TLS13 = 0x0304
VERSION_NAME = {SSL3: "SSL 3.0", TLS10: "TLS 1.0", TLS11: "TLS 1.1",
                TLS12: "TLS 1.2", TLS13: "TLS 1.3"}

_LEGACY_SUITE_IDS = [i for i in CIPHER_SUITES
                     if i not in (0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0x0000, 0x00FF)]
_TLS13_SUITE_IDS = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]

# named groups advertised (so a server will pick one and we can report it)
_GROUPS = [0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102,  # x25519,secp256/384/521,ffdhe
           0x001e, 0x0021, 0x0022, 0x0023]  # x448, brainpool tls13
_GROUP_NAMES = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001d: "x25519", 0x001e: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x001a: "brainpoolP256r1", 0x001b: "brainpoolP384r1", 0x001c: "brainpoolP512r1",
    0x001f: "brainpoolP256r1tls13", 0x0020: "brainpoolP384r1tls13", 0x0021: "brainpoolP512r1tls13",
}
_SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
             0x0401, 0x0501, 0x0601, 0x0807, 0x0808]


@dataclass
class CertInfo:
    subject_cn: str = ""
    issuer_cn: str = ""
    not_after: str = ""
    key_algo: str = ""
    key_bits: int | None = None
    curve: str = ""
    sig_algo: str = ""
    self_signed: bool = False


@dataclass
class HostProbe:
    host: str
    port: int
    reachable: bool = False
    tls: bool = False
    error: str = ""
    versions: list[str] = field(default_factory=list)
    # version name -> list of accepted suite names
    suites: dict[str, list[str]] = field(default_factory=dict)
    encrypt_then_mac: bool = False
    group: str = ""
    cert: CertInfo | None = None


# --------------------------------------------------------------------------- #
#  socket helpers
# --------------------------------------------------------------------------- #
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _read_record(sock: socket.socket) -> tuple[int, bytes] | None:
    head = _recv_exact(sock, 5)
    if len(head) < 5:
        return None
    rtype, _ver, length = struct.unpack("!BHH", head)
    if length == 0 or length > 0x4000 + 2048:
        return rtype, b""
    return rtype, _recv_exact(sock, length)


# --------------------------------------------------------------------------- #
#  ClientHello construction
# --------------------------------------------------------------------------- #
def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _build_client_hello(server_name: str, suite_ids: list[int],
                        record_version: int, tls13: bool) -> bytes:
    rnd = os.urandom(32)
    session_id = b""
    suites = b"".join(struct.pack("!H", s) for s in suite_ids)
    suites = struct.pack("!H", len(suites)) + suites
    compression = b"\x01\x00"  # 1 method: null

    exts = b""
    # SNI
    if server_name and not _is_ip(server_name):
        try:
            name = server_name.encode("idna")
        except (UnicodeError, ValueError):
            name = server_name.encode("ascii", "ignore")
        if name:
            sni = struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
            exts += _ext(0x0000, sni)
    # supported_groups
    g = b"".join(struct.pack("!H", x) for x in _GROUPS)
    exts += _ext(0x000a, struct.pack("!H", len(g)) + g)
    # ec_point_formats: uncompressed
    exts += _ext(0x000b, b"\x01\x00")
    # signature_algorithms
    sa = b"".join(struct.pack("!H", x) for x in _SIG_ALGS)
    exts += _ext(0x000d, struct.pack("!H", len(sa)) + sa)
    # encrypt_then_mac (empty) — server echoes it if supported
    exts += _ext(0x0016, b"")
    # extended_master_secret
    exts += _ext(0x0017, b"")
    # renegotiation_info (empty)
    exts += _ext(0xff01, b"\x00")
    if tls13:
        # supported_versions: TLS1.3 + 1.2
        sv = b"\x04" + struct.pack("!HH", TLS13, TLS12)
        exts += _ext(0x002b, sv)
        # key_share: x25519 dummy 32-byte pub
        ks_entry = struct.pack("!HH", 0x001d, 32) + os.urandom(32)
        exts += _ext(0x0033, struct.pack("!H", len(ks_entry)) + ks_entry)
        # psk_key_exchange_modes
        exts += _ext(0x002d, b"\x01\x01")

    ext_block = struct.pack("!H", len(exts)) + exts
    body = (struct.pack("!H", record_version) + rnd +
            struct.pack("!B", len(session_id)) + session_id +
            suites + compression + ext_block)
    hs = struct.pack("!B", 1) + struct.pack("!I", len(body))[1:] + body  # type=1 + 3-byte len
    rec = struct.pack("!BHH", 22, record_version, len(hs)) + hs
    return rec


def _is_ip(host: str) -> bool:
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return ":" in host


# --------------------------------------------------------------------------- #
#  ServerHello parsing
# --------------------------------------------------------------------------- #
def _parse_server_hello(payload: bytes) -> dict | None:
    # payload begins with handshake messages; find ServerHello (type 2)
    if len(payload) < 4 or payload[0] != 2:
        return None
    hs_len = int.from_bytes(payload[1:4], "big")
    body = payload[4:4 + hs_len]
    if len(body) < 38:
        return None
    pos = 2 + 32  # server_version + random
    sid_len = body[pos]; pos += 1 + sid_len
    if pos + 3 > len(body):
        return None
    cipher = struct.unpack_from("!H", body, pos)[0]; pos += 2
    pos += 1  # compression
    negotiated_version = None
    etm = False
    if pos + 2 <= len(body):
        ext_total = struct.unpack_from("!H", body, pos)[0]; pos += 2
        end = min(pos + ext_total, len(body))
        while pos + 4 <= end:
            etype, elen = struct.unpack_from("!HH", body, pos); pos += 4
            edata = body[pos:pos + elen]; pos += elen
            if etype == 0x002b and len(edata) >= 2:
                negotiated_version = struct.unpack("!H", edata[:2])[0]
            elif etype == 0x0016:
                etm = True
    return {"cipher": cipher, "version": negotiated_version, "etm": etm}


# --------------------------------------------------------------------------- #
#  RDP preamble (so port 3389 can be probed)
# --------------------------------------------------------------------------- #
def _rdp_negotiate(sock: socket.socket) -> bool:
    # X.224 Connection Request with RDP_NEG_REQ requesting TLS (PROTOCOL_SSL=1)
    neg = struct.pack("<BBHI", 0x01, 0x00, 0x0008, 0x00000001)
    cookie = b"Cookie: mstshash=audit\r\n"
    x224 = struct.pack("!BBHHB", 0x0E, 0xE0, 0x0000, 0x0000, 0x00) + cookie + neg
    tpkt = struct.pack("!BBH", 0x03, 0x00, 4 + len(x224)) + x224
    sock.sendall(tpkt)
    resp = _recv_exact(sock, 4)
    if len(resp) < 4 or resp[0] != 0x03:
        return False
    total = struct.unpack("!H", resp[2:4])[0]
    _recv_exact(sock, max(0, total - 4))
    return True


# --------------------------------------------------------------------------- #
#  single handshake attempt
# --------------------------------------------------------------------------- #
def _handshake(host: str, port: int, suite_ids: list[int], record_version: int,
               tls13: bool, starttls: str | None, timeout: float,
               want_cert: bool = False):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        if starttls == "rdp":
            if not _rdp_negotiate(sock):
                return None, None
        hello = _build_client_hello(host, suite_ids, record_version, tls13)
        sock.sendall(hello)
        flight = b""
        sh = None
        for _ in range(8):
            rec = _read_record(sock)
            if rec is None:
                break
            rtype, data = rec
            if rtype == 21:      # alert -> rejected
                return None, None
            if rtype == 22:
                flight += data
                if sh is None:
                    sh = _parse_server_hello(flight)
                if not want_cert and sh:
                    return sh, None
                if want_cert and b"\x0b" in flight[:1] or (want_cert and _has_cert(flight)):
                    break
            else:
                break
        cert = _extract_cert(flight) if want_cert else None
        return sh, cert


def _has_cert(flight: bytes) -> bool:
    # scan handshake messages for a Certificate (11) message
    pos = 0
    while pos + 4 <= len(flight):
        mtype = flight[pos]
        mlen = int.from_bytes(flight[pos + 1:pos + 4], "big")
        if mtype == 11:
            return True
        pos += 4 + mlen
    return False


# --------------------------------------------------------------------------- #
#  certificate extraction (from TLS<=1.2 handshake flight)
# --------------------------------------------------------------------------- #
def _extract_cert(flight: bytes) -> CertInfo | None:
    pos = 0
    der = None
    while pos + 4 <= len(flight):
        mtype = flight[pos]
        mlen = int.from_bytes(flight[pos + 1:pos + 4], "big")
        body = flight[pos + 4:pos + 4 + mlen]
        if mtype == 11 and len(body) >= 6:
            # Certificate: certs_len(3) then [cert_len(3)+cert]...
            total = int.from_bytes(body[0:3], "big")
            if len(body) >= 3 + 3:
                clen = int.from_bytes(body[3:6], "big")
                der = body[6:6 + clen]
            break
        pos += 4 + mlen
    if not der:
        return None
    try:
        from .x509mini import parse_certificate
        return parse_certificate(der)
    except Exception:
        return CertInfo()


# --------------------------------------------------------------------------- #
#  public API
# --------------------------------------------------------------------------- #
def probe(host: str, port: int, starttls: str | None = None,
          timeout: float = 6.0, max_suites: int = 64) -> HostProbe:
    res = HostProbe(host=host, port=port)
    # reachability
    try:
        with socket.create_connection((host, port), timeout=timeout):
            res.reachable = True
    except OSError as exc:
        res.error = str(exc)
        return res

    got_cert = False
    # legacy versions 1.2..ssl3
    for ver in (TLS12, TLS11, TLS10, SSL3):
        remaining = list(_LEGACY_SUITE_IDS)
        accepted: list[str] = []
        for _ in range(max_suites):
            if not remaining:
                break
            try:
                sh, cert = _handshake(host, port, remaining + [0x00FF], ver, False,
                                      starttls, timeout,
                                      want_cert=(not got_cert and ver == TLS12))
            except OSError:
                break
            if not sh:
                break
            cid = sh["cipher"]
            name = CIPHER_SUITES.get(cid, f"0x{cid:04X}")
            if cid in remaining:
                remaining.remove(cid)
            accepted.append(name)
            if sh.get("etm"):
                res.encrypt_then_mac = True
            if cert and not got_cert:
                res.cert = cert
                got_cert = True
            if len(accepted) == 1 and cid not in CIPHER_SUITES and cid != 0x00FF:
                break
        if accepted:
            res.tls = True
            vname = VERSION_NAME[ver]
            res.versions.append(vname)
            res.suites[vname] = _dedupe(accepted)

    # TLS 1.3
    remaining13 = list(_TLS13_SUITE_IDS)
    accepted13: list[str] = []
    for _ in range(len(_TLS13_SUITE_IDS) + 1):
        if not remaining13:
            break
        try:
            sh, _ = _handshake(host, port, remaining13, TLS12, True, starttls, timeout)
        except OSError:
            break
        if not sh or sh.get("version") != TLS13:
            break
        cid = sh["cipher"]
        name = CIPHER_SUITES.get(cid, f"0x{cid:04X}")
        if cid in remaining13:
            remaining13.remove(cid)
        accepted13.append(name)
    if accepted13:
        res.tls = True
        res.versions.append("TLS 1.3")
        res.suites["TLS 1.3"] = _dedupe(accepted13)

    if not res.tls and res.reachable:
        res.error = res.error or "no TLS handshake (port open but not TLS, or filtered)"
    return res


def _dedupe(seq: list[str]) -> list[str]:
    seen = set(); out = []
    for s in seq:
        if s not in seen:
            seen |= {s}; out.append(s)
    return out
