"""Find accounts that SHARE a password, by grouping identical NT hashes.

This is NOT password cracking and NOT weak-password analysis. We never recover,
guess, or rate a password. We only answer one question:

    "Which accounts have the *same* NT hash as each other?"

Two accounts with the same hash have the same password. That is a lateral-
movement shortcut: compromise one, pass-the-hash to the rest. You get the
names so the owners can be told to set unique passwords.

No hash value ever leaves this module or appears in any report.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
from .sources import HashRecord


@dataclass
class SharedGroup:
    label: str                 # opaque id ("SP-001"); never the hash
    members: list[str]         # identities that share one password
    size: int
    is_empty_password: bool = False   # the shared hash is the empty-password hash
    includes_machines: bool = False


@dataclass
class PasswordAnalysis:
    total_accounts: int = 0
    distinct_passwords: int = 0
    shared_groups: list[SharedGroup] = field(default_factory=list)
    accounts_sharing: int = 0
    empty_password_accounts: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def group_count(self) -> int:
        return len(self.shared_groups)

    def group_of(self, identity: str) -> SharedGroup | None:
        ident = identity.lower()
        for g in self.shared_groups:
            if any(m.lower() == ident for m in g.members):
                return g
        return None


def _fingerprint(nt_hash: str) -> str:
    return hashlib.sha256(nt_hash.encode()).hexdigest()[:8]


def analyze(records: list[HashRecord],
            include_machines: bool = False,
            min_group: int = 2) -> PasswordAnalysis:
    """Group identities by identical NT hash.

    min_group=2 means "report any password used by 2+ accounts".
    """
    res = PasswordAnalysis()
    buckets: dict[str, list[str]] = {}
    for rec in records:
        if rec.is_machine and not include_machines:
            continue
        res.total_accounts += 1
        buckets.setdefault(rec.nt_hash, []).append(rec.identity)

    res.distinct_passwords = len(buckets)
    ordered = sorted(buckets.items(), key=lambda kv: (-len(kv[1]), _fingerprint(kv[0])))
    counter = 0
    for nt_hash, members in ordered:
        if len(members) < min_group:
            continue
        counter += 1
        is_empty = nt_hash == EMPTY_NT_HASH
        members = sorted(set(members), key=str.lower)
        res.shared_groups.append(SharedGroup(
            label=f"SP-{counter:03d}",
            members=members,
            size=len(members),
            is_empty_password=is_empty,
            includes_machines=any(m.endswith("$") for m in members),
        ))
        res.accounts_sharing += len(members)
    # an empty password is a finding even for a single account
    res.empty_password_accounts = sorted(set(buckets.get(EMPTY_NT_HASH, [])), key=str.lower)
    return res
