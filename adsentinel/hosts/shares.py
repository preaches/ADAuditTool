"""Share permission evaluation (pure Python, testable anywhere)."""

from __future__ import annotations

from typing import Any

from ..sd import parse_security_descriptor

STYPE_MASK = 0x0F
STYPE_PRINTQ = 0x01
STYPE_IPC = 0x03
STYPE_SPECIAL = 0x80000000
GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL = 0x80000000, 0x40000000, 0x20000000, 0x10000000
FILE_ALL_ACCESS = 0x001F01FF
WRITE_BITS = GENERIC_WRITE | GENERIC_ALL | 0x0002 | 0x0004 | 0x0010 | 0x0040 | 0x00040000 | 0x00080000
LOW_PRIV = {"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous Logon", "S-1-5-11": "Authenticated Users",
            "S-1-5-32-545": "Users"}
RANK = {"": 0, "read": 1, "write": 2, "full": 3}


def access_label(mask: int) -> str:
    if mask & GENERIC_ALL or (mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS:
        return "full"
    if mask & WRITE_BITS:
        return "write"
    return "read" if mask else ""


def exposure(share: dict[str, Any], domain_sid: str = "") -> list[dict[str, str]]:
    """Broad principals with access to a non-administrative, non-printer share."""
    stype = share.get("type", 0)
    name = share.get("name", "")
    if (stype & STYPE_MASK) in (STYPE_PRINTQ, STYPE_IPC) or stype & STYPE_SPECIAL or name.endswith("$"):
        return []
    raw = share.get("sd")
    if raw is None:
        return []
    sd = parse_security_descriptor(bytes.fromhex(raw) if isinstance(raw, str) else raw)
    broad = dict(LOW_PRIV)
    if domain_sid:
        broad[domain_sid + "-513"] = "Domain Users"
        broad[domain_sid + "-515"] = "Domain Computers"
    if not sd.has_dacl:
        return [{"principal": "Everyone", "access": "full", "severity": "Critical",
                 "note": "NULL DACL"}]
    best: dict[str, str] = {}
    for ace in sd.aces:
        if not ace.is_allow or ace.sid not in broad:
            continue
        label = access_label(ace.mask)
        if RANK[label] > RANK[best.get(ace.sid, "")]:
            best[ace.sid] = label
    out = []
    for sid, label in best.items():
        if sid == "S-1-5-7" or (sid == "S-1-1-0" and label != "read"):
            sev = "Critical"
        elif label != "read":
            sev = "High"
        else:
            sev = "Low"           # share-level read for broad groups is common; NTFS decides
        out.append({"principal": broad[sid], "access": label, "severity": sev, "note": ""})
    return sorted(out, key=lambda x: (-RANK[x["access"]], x["principal"]))
