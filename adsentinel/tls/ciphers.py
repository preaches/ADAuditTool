"""IANA cipher-suite registry (security-relevant subset) + BSI TR-02102-2
(version 2026-01) compliance classification.

The allow-lists below are transcribed from BSI TR-02102-2, version 2026-01
(the edition current at build time). Suites not on the allow-list are treated
as non-compliant; CBC suites are only compliant when the server also negotiates
the Encrypt-then-MAC extension, which the prober records separately.
"""
from __future__ import annotations

# --- id -> name for the suites a Windows estate realistically offers ---------
# (2-byte suite id as int -> IANA name)
CIPHER_SUITES: dict[int, str] = {
    # TLS 1.3
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    # ECDHE-ECDSA
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
    0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    # ECDHE-RSA
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    # DHE-RSA
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
    0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    # DHE-DSS
    0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
    0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
    0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
    0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
    0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
    0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
    # RSA (static key exchange, no PFS)
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM",
    0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    # --- weak / legacy (we WANT to detect these) ---
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}

NAME_TO_ID = {v: k for k, v in CIPHER_SUITES.items()}

# --- BSI TR-02102-2 (2026-01) ------------------------------------------------
# AEAD suites allowed unconditionally ('*' group in the guideline)
BSI_AEAD_ALLOWED = {
    "TLS_AES_128_GCM_SHA256", "TLS_AES_128_CCM_SHA256", "TLS_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_RSA_WITH_AES_128_CCM", "TLS_DHE_RSA_WITH_AES_256_CCM",
    # static (EC)DH variants — recommended only up to 2026
    "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DH_DSS_WITH_AES_128_GCM_SHA256", "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
    "TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
    # PSK families
    "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
    "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
    "TLS_DHE_PSK_WITH_AES_128_CCM", "TLS_DHE_PSK_WITH_AES_256_CCM",
    "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
}

# CBC suites allowed ONLY when Encrypt-then-MAC is negotiated
BSI_CBC_ETM_ALLOWED = {
    "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
    "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_DH_DSS_WITH_AES_128_CBC_SHA256", "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
    "TLS_DH_RSA_WITH_AES_128_CBC_SHA256", "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
    "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
    "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
}

# suites recommended only until 2026 (static DH/ECDH, RSA-PSK) -> "legacy"
BSI_LEGACY_UNTIL_2026 = {
    "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_DH_DSS_WITH_AES_128_GCM_SHA256", "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
    "TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
    "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
    "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
    "TLS_DH_DSS_WITH_AES_128_CBC_SHA256", "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
    "TLS_DH_RSA_WITH_AES_128_CBC_SHA256", "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
    "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
}

# BSI minimum key sizes (bits)
BSI_MIN_KEY = {"RSA": 3000, "DSA": 3000, "DH": 3000, "ECDSA": 250, "ECDH": 250}

# allowed named groups / curves (names as commonly reported)
BSI_ALLOWED_GROUPS = {
    "secp256r1", "secp384r1", "secp521r1",
    "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1",
    "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13",
    "ffdhe3072", "ffdhe4096",
}

ALLOWED_TLS_VERSIONS = {"TLS 1.2", "TLS 1.3"}
FORBIDDEN_TLS_VERSIONS = {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}

# verdict ranks
COMPLIANT = "compliant"
LEGACY = "compliant-legacy"       # allowed but only transitionally / needs EtM
NON_COMPLIANT = "non-compliant"
UNKNOWN = "unknown"

_RANK = {COMPLIANT: 0, LEGACY: 1, NON_COMPLIANT: 2, UNKNOWN: 1}


def worst(a: str, b: str) -> str:
    return a if _RANK.get(a, 1) >= _RANK.get(b, 1) else b


def classify_suite(name: str, etm: bool = False) -> tuple[str, str]:
    """Return (verdict, reason) for a cipher suite name under BSI 2026-01."""
    if not name:
        return UNKNOWN, "unknown suite"
    upper = name.upper()
    if "NULL" in upper:
        return NON_COMPLIANT, "no encryption (NULL)"
    if "EXPORT" in upper or "_40_" in upper or "DES40" in upper:
        return NON_COMPLIANT, "export-grade"
    if "RC4" in upper:
        return NON_COMPLIANT, "RC4 stream cipher (broken)"
    if "3DES" in upper or "DES_EDE" in upper:
        return NON_COMPLIANT, "3DES (64-bit block, Sweet32)"
    if "CHACHA20" in upper:
        # strong modern AEAD, but BSI TR-02102-2 does not list it
        return NON_COMPLIANT, "ChaCha20-Poly1305 — strong AEAD but not on BSI allow-list"
    if upper.endswith("_WITH_DES_CBC_SHA") or "_DES_CBC" in upper:
        return NON_COMPLIANT, "single DES"
    if name in BSI_AEAD_ALLOWED:
        if name in BSI_LEGACY_UNTIL_2026:
            return LEGACY, "static (EC)DH / RSA-PSK — recommended only until 2026"
        return COMPLIANT, "AEAD with PFS on BSI allow-list"
    if name in BSI_CBC_ETM_ALLOWED:
        if etm:
            if name in BSI_LEGACY_UNTIL_2026:
                return LEGACY, "CBC+EtM, static KX — until 2026"
            return LEGACY, "CBC allowed only with Encrypt-then-MAC"
        return NON_COMPLIANT, "CBC suite without Encrypt-then-MAC"
    # CBC-SHA1 and everything else not listed
    if upper.endswith("_CBC_SHA"):
        return NON_COMPLIANT, "CBC-SHA1 (not BSI-listed)"
    if "_WITH_AES_" in upper and "_CBC_" in upper:
        return NON_COMPLIANT, "CBC suite not on BSI allow-list"
    if upper.startswith("TLS_RSA_WITH"):
        return NON_COMPLIANT, "static RSA key exchange — no forward secrecy"
    return NON_COMPLIANT, "not on BSI TR-02102-2 allow-list"


def classify_version(version: str) -> tuple[str, str]:
    if version in ALLOWED_TLS_VERSIONS:
        return COMPLIANT, "allowed protocol version"
    if version in FORBIDDEN_TLS_VERSIONS:
        return NON_COMPLIANT, "protocol version forbidden by BSI"
    return UNKNOWN, "unrecognised protocol version"


def key_verdict(algo: str, bits: int | None) -> tuple[str, str]:
    algo = (algo or "").upper()
    minimum = None
    # check EC variants before DSA/DH ("DSA" is a substring of "ECDSA")
    for k in ("ECDSA", "ECDH", "RSA", "DSA", "DH"):
        if k in algo:
            minimum = BSI_MIN_KEY[k]
            break
    if minimum is None or bits is None:
        return UNKNOWN, f"{algo or 'key'} size not evaluated"
    if bits >= minimum:
        return COMPLIANT, f"{algo} {bits}-bit >= {minimum}"
    return NON_COMPLIANT, f"{algo} {bits}-bit < BSI minimum {minimum}"
