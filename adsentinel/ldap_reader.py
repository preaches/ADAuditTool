"""Read-only, paged LDAP access.

This module is the only gate between the scanner and the directory. It exposes
search operations only. Filters are fixed by the collectors, attributes must be on
the approved list, and every search is paged and paced to protect the domain
controller. Secret-bearing attributes (password hashes, LAPS passwords, key
material) are deliberately absent from the approved list.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from math import isfinite
from time import sleep
from typing import Protocol

Value = str | bytes

# Attributes the scanner may read. Anything not listed here is rejected.
# Never add: unicodePwd, ntPwdHistory, lmPwdHistory, supplementalCredentials,
# ms-Mcs-AdmPwd, msLAPS-Password, msLAPS-EncryptedPassword, userPassword.
APPROVED_ATTRIBUTES = frozenset({
    "distinguishedName", "objectClass", "objectSid", "sAMAccountName", "cn", "name",
    "description", "info", "dnsHostName", "operatingSystem", "operatingSystemVersion",
    "userAccountControl", "servicePrincipalName", "pwdLastSet", "lastLogonTimestamp",
    "whenCreated", "whenChanged", "adminCount", "sIDHistory", "primaryGroupID",
    "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-KeyCredentialLink", "msDS-SupportedEncryptionTypes", "ms-DS-CreatorSID",
    "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
    "msDS-Behavior-Version", "ms-DS-MachineAccountQuota",
    "minPwdLength", "pwdHistoryLength", "pwdProperties", "lockoutThreshold",
    "maxPwdAge", "minPwdAge", "lockoutDuration", "lockOutObservationWindow",
    "nTSecurityDescriptor", "trustPartner", "trustDirection", "trustType",
    "trustAttributes", "securityIdentifier", "lDAPDisplayName", "dSHeuristics",
    "msDS-EnabledFeatureBL", "defaultNamingContext", "configurationNamingContext",
    "schemaNamingContext", "rootDomainNamingContext", "domainFunctionality",
    "forestFunctionality", "dnsRoot", "member", "managedBy", "displayName",
    "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature",
    "msPKI-Template-Schema-Version", "msPKI-Minimal-Key-Size", "msPKI-Private-Key-Flag",
    "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "certificateTemplates",
    "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled",
    "msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutThreshold",
    "msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo", "gPLink",
    # v1.0: attack-vector coverage. msDS-GroupMSAMembership is the descriptor of who MAY
    # read a gMSA password (not the password); msDS-ReplValueMetaData is replication
    # metadata (who/when a group member was added). Neither carries secret material.
    "msDS-GroupMSAMembership", "msDS-ReplValueMetaData", "msDS-OIDToGroupLink",
    "msPKI-Cert-Template-OID", "msPKI-Certificate-Policy", "gPCFileSysPath", "flags",
})

SCOPES = {"base", "onelevel", "subtree"}
SD_OWNER, SD_GROUP, SD_DACL = 0x1, 0x2, 0x4
_FILTER_OK = re.compile(r"^[A-Za-z0-9()&|!=<>~:.,_\-\\ *$@/+]*$")


def escape_filter_value(value: str) -> str:
    """Escape a value for use inside an LDAP filter (RFC 4515)."""
    out = []
    for ch in value:
        if ch in "\\*()\x00":
            out.append("\\%02x" % ord(ch))
        elif ord(ch) > 127:
            out.extend("\\%02x" % b for b in ch.encode("utf-8"))
        else:
            out.append(ch)
    return "".join(out)


def sid_bytes_to_filter(raw: bytes) -> str:
    return "".join("\\%02x" % b for b in raw)


@dataclass(frozen=True)
class SearchQuery:
    base_dn: str
    filter: str
    attributes: tuple[str, ...]
    scope: str = "subtree"
    sd_flags: int | None = None

    def __post_init__(self) -> None:
        if "\x00" in self.base_dn:
            raise ValueError("Invalid base DN")
        if self.scope not in SCOPES:
            raise ValueError("Unsupported scope")
        if not self.filter.startswith("(") or not _FILTER_OK.match(self.filter):
            raise ValueError("Unsupported filter syntax")
        if self.filter.count("(") != self.filter.count(")"):
            raise ValueError("Unbalanced filter")
        if not self.attributes or not set(self.attributes) <= APPROVED_ATTRIBUTES:
            raise ValueError("Only approved attributes may be read")
        if self.sd_flags is not None:
            if not 1 <= self.sd_flags <= 0xF:
                raise ValueError("Invalid SD flags")
            if "nTSecurityDescriptor" not in self.attributes:
                raise ValueError("SD flags require nTSecurityDescriptor")


@dataclass(frozen=True)
class DirectoryEntry:
    dn: str
    attributes: Mapping[str, tuple[Value, ...]]

    def one(self, name: str, default: Value | None = None) -> Value | None:
        values = self.attributes.get(name)
        return values[0] if values else default

    def text(self, name: str, default: str = "") -> str:
        value = self.one(name)
        if value is None:
            return default
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else value

    def number(self, name: str, default: int = 0) -> int:
        value = self.one(name)
        if value is None:
            return default
        try:
            return int(value)
        except (TypeError, ValueError):
            return default


class SearchTransport(Protocol):
    def pages(
        self, query: SearchQuery, *, page_size: int, timeout: float
    ) -> Iterator[tuple[DirectoryEntry, ...]]:
        """Yield result pages for one search. Must not modify any directory data."""
        ...


@dataclass(frozen=True, slots=True)
class ReadOnlyLDAP:
    _transport: SearchTransport
    page_size: int = 500
    delay: float = 0.1
    timeout: float = 30.0
    max_pages: int = 20000
    truncated: list[str] = field(default_factory=list)   # objects whose values were cut by the server

    def __post_init__(self) -> None:
        if not 1 <= self.page_size <= 1000 or not 1 <= self.max_pages <= 100000:
            raise ValueError("Invalid paging limits")
        if not isfinite(self.delay) or not 0 <= self.delay <= 60:
            raise ValueError("Invalid page delay")
        if not isfinite(self.timeout) or not 0 < self.timeout <= 300:
            raise ValueError("Invalid search timeout")

    def search(self, query: SearchQuery) -> Iterator[DirectoryEntry]:
        count = 0
        # LDAP attribute names are case-insensitive and AD answers with the schema's own
        # spelling (ask for ms-DS-CreatorSID, get mS-DS-CreatorSID). Compare without case
        # and hand the checks the spelling they asked for.
        canonical = {name.lower(): name for name in query.attributes}
        for page in self._transport.pages(query, page_size=self.page_size, timeout=self.timeout):
            if count:
                sleep(self.delay)
            count += 1
            if count > self.max_pages:
                raise RuntimeError("LDAP page limit reached before search completion")
            if len(page) > self.page_size:
                raise ValueError("Transport exceeded the requested page size")
            for entry in page:
                # Attribute names may carry range suffixes, e.g. member;range=0-1499.
                unsolicited = sorted(name for name in entry.attributes
                                     if name.split(";")[0].lower() not in canonical)
                if unsolicited:
                    raise ValueError("Transport returned an unsolicited attribute: %s"
                                     % ", ".join(unsolicited[:3]))
                entry = self._canonical_names(entry, canonical)
                if any(";" in name for name in entry.attributes):
                    entry = self._merge_ranges(entry)
                yield entry

    @staticmethod
    def _canonical_names(entry: DirectoryEntry, canonical: dict[str, str]) -> DirectoryEntry:
        renamed: dict[str, tuple[Value, ...]] = {}
        for name, values in entry.attributes.items():
            base, sep, suffix = name.partition(";")
            key = canonical[base.lower()] + sep + suffix
            renamed[key] = renamed.get(key, ()) + tuple(values)
        return DirectoryEntry(entry.dn, renamed)

    def _merge_ranges(self, entry: DirectoryEntry) -> DirectoryEntry:
        """Give 'name;range=0-1499' its plain name so checks see the values. The rest of the
        values stay on the server; the object is recorded so the report can say so."""
        merged: dict[str, tuple[Value, ...]] = {}
        for name, values in entry.attributes.items():
            base = name.split(";")[0]
            merged[base] = merged.get(base, ()) + tuple(values)
            if ";range=" in name.lower() and not name.lower().endswith("-*"):
                self.truncated.append("%s (%s)" % (entry.dn, base))
        return DirectoryEntry(entry.dn, merged)
