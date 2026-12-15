"""Tiny DER / X.509 parser — just enough to pull the fields BSI cares about:
subject/issuer CN, notAfter, public-key algorithm + size, signature algorithm.
No third-party crypto library.
"""
from __future__ import annotations

from .prober import CertInfo  # dataclass defined there

_OID_CN = "2.5.4.3"
_OID_RSA = "1.2.840.113549.1.1.1"
_OID_EC = "1.2.840.10045.2.1"
_CURVES = {
    "1.2.840.10045.3.1.7": ("secp256r1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256),
    "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}
_SIG_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
}


def _read_tlv(buf: bytes, pos: int):
    """Return (tag, header_len, length, value_start, next_pos)."""
    tag = buf[pos]
    ln = buf[pos + 1]
    p = pos + 2
    if ln & 0x80:
        num = ln & 0x7F
        ln = int.from_bytes(buf[p:p + num], "big")
        p += num
    return tag, p - pos, ln, p, p + ln


def _children(buf: bytes, start: int, end: int):
    out = []
    pos = start
    while pos < end:
        tag, _hl, ln, vs, nxt = _read_tlv(buf, pos)
        out.append((tag, vs, vs + ln))
        pos = nxt
    return out


def _oid(buf: bytes, start: int, end: int) -> str:
    data = buf[start:end]
    if not data:
        return ""
    first = data[0]
    vals = [str(first // 40), str(first % 40)]
    n = 0
    for b in data[1:]:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            vals.append(str(n)); n = 0
    return ".".join(vals)


def _text(buf: bytes, start: int, end: int) -> str:
    return buf[start:end].decode("utf-8", "replace").strip()


def _find_cn(buf: bytes, name_start: int, name_end: int) -> str:
    # Name = SEQUENCE OF RDN(SET OF ATV SEQUENCE{OID, value})
    for _t, rvs, rve in _children(buf, name_start, name_end):   # each RDN SET
        for _t2, svs, sve in _children(buf, rvs, rve):          # each ATV SEQ
            kids = _children(buf, svs, sve)
            if len(kids) >= 2 and kids[0][0] == 0x06:
                if _oid(buf, kids[0][1], kids[0][2]) == _OID_CN:
                    return _text(buf, kids[1][1], kids[1][2])
    return ""


def parse_certificate(der: bytes) -> CertInfo:
    info = CertInfo()
    try:
        # Certificate SEQ
        _t, _hl, _ln, vs, ve = _read_tlv(der, 0)
        top = _children(der, vs, ve)
        tbs_t, tbs_s, tbs_e = top[0]
        # signatureAlgorithm (2nd element of Certificate)
        if len(top) >= 2:
            sa = _children(der, top[1][1], top[1][2])
            if sa and sa[0][0] == 0x06:
                info.sig_algo = _SIG_OIDS.get(_oid(der, sa[0][1], sa[0][2]),
                                              _oid(der, sa[0][1], sa[0][2]))
        tbs = _children(der, tbs_s, tbs_e)
        # optional [0] version
        idx = 0
        if tbs and tbs[0][0] == 0xA0:
            idx = 1
        # tbs: version?, serial, signature(algid), issuer, validity, subject, spki
        serial = tbs[idx]; sig = tbs[idx + 1]
        issuer = tbs[idx + 2]; validity = tbs[idx + 3]
        subject = tbs[idx + 4]; spki = tbs[idx + 5]

        info.issuer_cn = _find_cn(der, issuer[1], issuer[2])
        info.subject_cn = _find_cn(der, subject[1], subject[2])
        info.self_signed = bool(info.issuer_cn) and info.issuer_cn == info.subject_cn

        val_kids = _children(der, validity[1], validity[2])
        if len(val_kids) >= 2:
            info.not_after = _text(der, val_kids[1][1], val_kids[1][2])

        # subjectPublicKeyInfo
        spki_kids = _children(der, spki[1], spki[2])
        algid = _children(der, spki_kids[0][1], spki_kids[0][2])
        algo_oid = _oid(der, algid[0][1], algid[0][2]) if algid else ""
        bitstr = spki_kids[1]
        if algo_oid == _OID_RSA:
            info.key_algo = "RSA"
            # BIT STRING: skip leading unused-bits byte, then RSAPublicKey SEQUENCE
            bs, be = bitstr[1], bitstr[2]
            inner_start = bs + 1
            seqs = _children(der, inner_start, be)
            if seqs and seqs[0][0] == 0x30:
                rsa = _children(der, seqs[0][1], seqs[0][2])
                if rsa and rsa[0][0] == 0x02:
                    mod = der[rsa[0][1]:rsa[0][2]].lstrip(b"\x00")
                    info.key_bits = len(mod) * 8
        elif algo_oid == _OID_EC:
            info.key_algo = "ECDSA"
            if len(algid) >= 2 and algid[1][0] == 0x06:
                curve_oid = _oid(der, algid[1][1], algid[1][2])
                name, bits = _CURVES.get(curve_oid, ("", None))
                info.curve = name or curve_oid
                info.key_bits = bits
        else:
            info.key_algo = algo_oid
    except Exception:
        pass
    return info
