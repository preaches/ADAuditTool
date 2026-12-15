"""Parse offline NT-hash exports into {identity: nt_hash} records.

Supported inputs (all produced by *authorized* tooling you already run):
  * secretsdump / impacket  ``domain\\user:rid:lmhash:nthash:::``
  * pwdump                  ``user:rid:lmhash:nthash:::``
  * DSInternals             ``Get-ADDBAccount ... | ... NTHash`` CSV / "user nthash"
  * generic                 ``user:nthash``  or  ``user,nthash``

This module NEVER emits a hash into a report. Hashes live only in memory long
enough to be grouped, then are discarded. See analyze.py / report.py.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass

_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
# a machine-account / trust sAMAccountName ends with '$'
_MACHINE = re.compile(r"\$$")


@dataclass
class HashRecord:
    identity: str          # sAMAccountName or domain\user as found in the export
    nt_hash: str           # lowercase 32-hex
    lm_hash: str | None = None
    rid: int | None = None

    @property
    def is_machine(self) -> bool:
        return bool(_MACHINE.search(self.identity.split("\\")[-1]))


def _norm_hash(value: str) -> str | None:
    value = (value or "").strip()
    return value.lower() if _HEX32.match(value) else None


def _split_identity(ident: str) -> str:
    ident = ident.strip().strip('"')
    # keep just the account name part of DOMAIN\user, drop CN=.. if present
    if "\\" in ident:
        ident = ident.split("\\", 1)[1]
    return ident


def parse_secretsdump_line(line: str) -> HashRecord | None:
    """``user:rid:lm:nt:::`` (impacket secretsdump / pwdump)."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split(":")
    if len(parts) < 4:
        return None
    ident = _split_identity(parts[0])
    rid = None
    try:
        rid = int(parts[1])
    except (ValueError, IndexError):
        pass
    lm = _norm_hash(parts[2])
    nt = _norm_hash(parts[3])
    if not nt or not ident:
        return None
    return HashRecord(identity=ident, nt_hash=nt, lm_hash=lm, rid=rid)


def parse_generic_line(line: str) -> HashRecord | None:
    """``user:nthash`` or ``user,nthash`` or ``user<TAB>nthash``."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    for sep in (",", "\t", ":", None):
        parts = line.split(sep) if sep else line.split()
        if len(parts) >= 2:
            nt = _norm_hash(parts[-1])
            if nt:
                return HashRecord(identity=_split_identity(parts[0]), nt_hash=nt)
    return None


def load_hash_file(path: str) -> tuple[list[HashRecord], list[str]]:
    """Auto-detect the format of a hash export file. Returns (records, warnings)."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    return load_hash_text(text)


def load_hash_text(text: str) -> tuple[list[HashRecord], list[str]]:
    records: list[HashRecord] = []
    warnings: list[str] = []
    seen: set[tuple[str, str]] = set()

    # CSV with a header that names an NTHash column (DSInternals export)
    sniff = text[:4096].lower()
    if "nthash" in sniff and ("," in sniff or ";" in sniff):
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(io.StringIO(text), dialect=dialect)
        cols = {c.lower().strip(): c for c in (reader.fieldnames or [])}
        nt_col = next((cols[c] for c in cols if "nthash" in c), None)
        id_col = next((cols[c] for c in cols
                       if c in ("samaccountname", "name", "user", "account", "logonname")), None)
        if nt_col and id_col:
            for row in reader:
                nt = _norm_hash(row.get(nt_col, ""))
                ident = _split_identity(row.get(id_col, "") or "")
                if nt and ident:
                    key = (ident.lower(), nt)
                    if key not in seen:
                        seen |= {key}
                        records.append(HashRecord(identity=ident, nt_hash=nt))
            if records:
                return records, warnings

    # line-based formats
    for raw in text.splitlines():
        rec = parse_secretsdump_line(raw) or parse_generic_line(raw)
        if rec:
            key = (rec.identity.lower(), rec.nt_hash)
            if key not in seen:
                seen |= {key}
                records.append(rec)
    if not records:
        warnings.append("no NT-hash records recognised in input")
    return records, warnings
