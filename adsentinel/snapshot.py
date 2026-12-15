"""Collect a sanitized, JSON-serializable snapshot of the domain.

Every dataset is read once, read-only, and reduced to the facts the checks need.
Secrets and free text are never retained: descriptions are reduced to a boolean
"looks like a credential", key material to presence flags, and security
descriptors to parsed ACEs.
"""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .ldap_reader import (
    SD_DACL, SD_OWNER, DirectoryEntry, ReadOnlyLDAP, SearchQuery, escape_filter_value,
    sid_bytes_to_filter,
)
from .sd import Ace, SecurityDescriptor, parse_security_descriptor, sid_to_string

UAC_ACCOUNTDISABLE = 0x2
UAC_PASSWD_NOTREQD = 0x20
UAC_ENCRYPTED_TEXT_PWD_ALLOWED = 0x80
UAC_SERVER_TRUST = 0x2000
UAC_DONT_EXPIRE_PASSWORD = 0x10000
UAC_TRUSTED_FOR_DELEGATION = 0x80000
UAC_NOT_DELEGATED = 0x100000
UAC_USE_DES_KEY_ONLY = 0x200000
UAC_DONT_REQ_PREAUTH = 0x400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000
UAC_PARTIAL_SECRETS = 0x4000000
IN_CHAIN = "1.2.840.113556.1.4.1941"

# Privileged groups by well-known SID suffix (domain-relative) or full SID (builtin).
PRIVILEGED_GROUPS: dict[str, tuple[str, str]] = {
    # key: (kind, sid-or-rid)
    "Domain Admins": ("rid", "512"),
    "Schema Admins": ("rid", "518"),
    "Enterprise Admins": ("rid", "519"),
    "Group Policy Creator Owners": ("rid", "520"),
    "Cert Publishers": ("rid", "517"),
    "Key Admins": ("rid", "526"),
    "Enterprise Key Admins": ("rid", "527"),
    "Protected Users": ("rid", "525"),
    "Administrators": ("sid", "S-1-5-32-544"),
    "Account Operators": ("sid", "S-1-5-32-548"),
    "Server Operators": ("sid", "S-1-5-32-549"),
    "Print Operators": ("sid", "S-1-5-32-550"),
    "Backup Operators": ("sid", "S-1-5-32-551"),
}
TIER0_GROUPS = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
                "Account Operators", "Server Operators", "Print Operators",
                "Backup Operators", "Group Policy Creator Owners", "Cert Publishers",
                "Key Admins", "Enterprise Key Admins")

_SECRET_TEXT = re.compile(
    r"(?i)\b(pass(?:word|wd)?|pwd|kennwort|passwort|secret)\b\s*[:=]\s*\S{3,}")

USER_ATTRS = (
    "sAMAccountName", "objectSid", "userAccountControl", "servicePrincipalName",
    "pwdLastSet", "lastLogonTimestamp", "adminCount", "sIDHistory", "primaryGroupID",
    "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "msDS-KeyCredentialLink", "msDS-SupportedEncryptionTypes", "description", "info",
    "whenCreated",
)
COMPUTER_ATTRS = USER_ATTRS + (
    "dnsHostName", "operatingSystem", "operatingSystemVersion", "ms-DS-CreatorSID",
    "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime",
)


def filetime_to_epoch(value: int) -> float | None:
    if value <= 0 or value >= 0x7FFFFFFFFFFFFFFF:
        return None
    return value / 10_000_000 - 11_644_473_600


def interval_days(value: int) -> float | None:
    """Convert a negative 100-ns interval (maxPwdAge etc.) to days."""
    if value == 0 or value == -0x8000000000000000:
        return None
    return abs(value) / 10_000_000 / 86400


def _sid(entry: DirectoryEntry) -> str:
    raw = entry.one("objectSid")
    return sid_to_string(raw) if isinstance(raw, bytes) and raw else ""


def _principal(entry: DirectoryEntry, computer: bool = False) -> dict[str, Any]:
    uac = entry.number("userAccountControl")
    spn = [v if isinstance(v, str) else v.decode("utf-8", "replace")
           for v in entry.attributes.get("servicePrincipalName", ())]
    delegate = [v if isinstance(v, str) else v.decode("utf-8", "replace")
                for v in entry.attributes.get("msDS-AllowedToDelegateTo", ())]
    history = []
    for raw in entry.attributes.get("sIDHistory", ()):
        if isinstance(raw, bytes):
            try:
                history.append(sid_to_string(raw))
            except ValueError:
                history.append("invalid")
    text_hit = any(
        _SECRET_TEXT.search(entry.text(name)) for name in ("description", "info")
    )
    record: dict[str, Any] = {
        "dn": entry.dn,
        "sam": entry.text("sAMAccountName"),
        "sid": _sid(entry),
        "uac": uac,
        "enabled": not uac & UAC_ACCOUNTDISABLE,
        "spn": spn,
        "pwd_last_set": filetime_to_epoch(entry.number("pwdLastSet")),
        "last_logon": filetime_to_epoch(entry.number("lastLogonTimestamp")),
        "admin_count": entry.number("adminCount"),
        "sid_history": history,
        "primary_group": entry.number("primaryGroupID", 513),
        "delegate_to": delegate,
        "rbcd": bool(entry.attributes.get("msDS-AllowedToActOnBehalfOfOtherIdentity")),
        "keycred_count": len(entry.attributes.get("msDS-KeyCredentialLink", ())),
        "enc_types": entry.number("msDS-SupportedEncryptionTypes"),
        "secret_in_text": text_hit,
        "created": entry.text("whenCreated"),
    }
    if computer:
        record.update({
            "dns": entry.text("dnsHostName"),
            "os": entry.text("operatingSystem"),
            "os_version": entry.text("operatingSystemVersion"),
            "is_dc": bool(uac & UAC_SERVER_TRUST),
            "is_rodc": bool(uac & UAC_PARTIAL_SECRETS),
            "laps_legacy": bool(entry.attributes.get("ms-Mcs-AdmPwdExpirationTime")),
            "laps_windows": bool(entry.attributes.get("msLAPS-PasswordExpirationTime")),
            "creator_sid": (sid_to_string(entry.one("ms-DS-CreatorSID"))  # type: ignore[arg-type]
                            if isinstance(entry.one("ms-DS-CreatorSID"), bytes) else ""),
        })
    return record


SCHEMA = 2
V2_DATASETS = ("extra groups", "gmsa", "ous", "gpos", "object acls", "group changes",
               "userpassword", "pki oids")


@dataclass
class Snapshot:
    schema: int = SCHEMA
    collected_at: float = 0.0
    server: str = ""
    domain: dict[str, Any] = field(default_factory=dict)
    users: list[dict[str, Any]] = field(default_factory=list)
    computers: list[dict[str, Any]] = field(default_factory=list)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    trusts: list[dict[str, Any]] = field(default_factory=list)
    sds: dict[str, SecurityDescriptor] = field(default_factory=dict)
    sd_names: dict[str, str] = field(default_factory=dict)
    schema_attributes: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)
    registry: dict[str, Any] = field(default_factory=dict)
    sysvol: list[dict[str, Any]] = field(default_factory=list)
    gpo_templates: list[dict[str, Any]] = field(default_factory=list)
    audit_policies: list[dict[str, Any]] = field(default_factory=list)
    gpo_links: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    pki: dict[str, Any] = field(default_factory=dict)
    psos: list[dict[str, Any]] = field(default_factory=list)
    # ---- v1.0 attack-vector datasets ---------------------------------------------
    extra_groups: dict[str, dict[str, Any]] = field(default_factory=dict)   # DnsAdmins, Pre-Win2000
    gmsas: list[dict[str, Any]] = field(default_factory=list)
    ous: list[dict[str, Any]] = field(default_factory=list)                  # dn, sd, links
    gpos: list[dict[str, Any]] = field(default_factory=list)                 # guid, name, sd
    object_sds: dict[str, dict[str, Any]] = field(default_factory=dict)      # Tier 0 accounts, DCs
    group_changes: list[dict[str, Any]] = field(default_factory=list)        # member adds per group
    userpassword_accounts: list[str] = field(default_factory=list)
    oid_links: list[dict[str, Any]] = field(default_factory=list)            # ESC13
    # ---- optional modules (empty when not run) -----------------------------------
    hosts: list[dict[str, Any]] = field(default_factory=list)                # remote host results
    host_scan: dict[str, Any] = field(default_factory=dict)
    tls: list[dict[str, Any]] = field(default_factory=list)
    passwords: dict[str, Any] = field(default_factory=dict)
    events: dict[str, Any] = field(default_factory=dict)
    ca_config: list[dict[str, Any]] = field(default_factory=list)            # CA registry, ESC6/7/11/16
    web_enrollment: list[dict[str, Any]] = field(default_factory=list)       # ESC8 probes
    skipped: list[str] = field(default_factory=list)                         # modules not selected
    unavailable: dict[str, str] = field(default_factory=dict)

    # ---- helpers used by checks -------------------------------------------------
    @property
    def domain_sid(self) -> str:
        return self.domain.get("sid", "")

    def privileged_dns(self) -> set[str]:
        out: set[str] = set()
        for name in TIER0_GROUPS:
            out |= {m["dn"] for m in self.groups.get(name, {}).get("members", [])}
        return out

    def dc_computers(self) -> list[dict[str, Any]]:
        return [c for c in self.computers if c.get("is_dc")]

    def to_json(self) -> dict[str, Any]:
        data = asdict(self)
        data["sds"] = {k: asdict(v) for k, v in self.sds.items()}
        return data  # nested descriptors are converted by asdict as dataclasses

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> "Snapshot":
        data = dict(data)
        if "schema" not in data:                    # saved by v0.1: new datasets were never read
            unavailable = dict(data.get("unavailable") or {})
            for name in V2_DATASETS:
                unavailable.setdefault(name, "Snapshot was saved by an older version")
            data["unavailable"] = unavailable
            data["schema"] = 1
        sds = {key: _revive_sd(value) for key, value in data.pop("sds", {}).items()}
        known = {f for f in cls.__dataclass_fields__}
        data = {k: v for k, v in data.items() if k in known}
        for item in [*data.get("pki", {}).get("templates", []), *data.get("pki", {}).get("cas", []),
                     *data.get("ous", []), *data.get("gpos", []), *data.get("gmsas", []),
                     *data.get("object_sds", {}).values()]:
            for key in ("sd", "readers"):
                if isinstance(item.get(key), dict):
                    item[key] = _revive_sd(item[key])
        return cls(sds=sds, **data)


def _revive_sd(raw: dict[str, Any]) -> SecurityDescriptor:
    return SecurityDescriptor(raw["owner"], raw["group"], tuple(Ace(**a) for a in raw["aces"]),
                              raw["has_dacl"])


_REPL_VALUE = re.compile(
    r"<pszAttributeName>\s*member\s*</pszAttributeName>.*?<pszObjectDn>(?P<dn>[^<]*)</pszObjectDn>"
    r".*?<ftimeDeleted>(?P<deleted>[^<]*)</ftimeDeleted>.*?<ftimeCreated>(?P<created>[^<]*)</ftimeCreated>",
    re.S | re.I)


def parse_repl_value_metadata(values: list[str]) -> list[dict[str, Any]]:
    """Member add/remove times from msDS-ReplValueMetaData XML blobs (one blob per value)."""
    out = []
    for blob in values:
        m = _REPL_VALUE.search(blob)
        if not m:
            continue
        out.append({"member": m.group("dn").strip(), "added": _iso_epoch(m.group("created")),
                    "removed": _iso_epoch(m.group("deleted"))})
    return out


def _iso_epoch(text: str) -> float | None:
    import calendar
    text = (text or "").strip()
    if not text or text.startswith("1601"):
        return None
    try:
        return float(calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")))
    except ValueError:
        return None


_GPLINK = re.compile(r"\[LDAP://cn=(\{[0-9a-fA-F-]+\})[^;\]]*;(\d+)\]", re.IGNORECASE)


def parse_gplink(text: str) -> list[dict[str, Any]]:
    links = []
    for match in _GPLINK.finditer(text or ""):
        flags = int(match.group(2))
        links.append({"guid": match.group(1).upper(), "disabled": bool(flags & 1),
                      "enforced": bool(flags & 2)})
    return links


class Collector:
    """Runs all LDAP reads. One failing dataset never stops the others."""

    def __init__(self, ldap: ReadOnlyLDAP, server: str = "") -> None:
        self.ldap = ldap
        self.snap = Snapshot(collected_at=time.time(), server=server)

    def run(self) -> Snapshot:
        snap = self.snap
        try:
            rootdse = next(self.ldap.search(SearchQuery(
                "", "(objectClass=*)",
                ("defaultNamingContext", "configurationNamingContext",
                 "schemaNamingContext", "dnsHostName", "domainFunctionality",
                 "forestFunctionality"), "base")))
        except Exception as exc:  # cannot continue without naming contexts
            snap.unavailable["rootDSE"] = repr(exc)
            return snap
        self.base = rootdse.text("defaultNamingContext")
        self.config_nc = rootdse.text("configurationNamingContext")
        self.schema_nc = rootdse.text("schemaNamingContext")
        snap.domain["dn"] = self.base
        snap.domain["forest_level"] = rootdse.number("forestFunctionality", -1)
        snap.domain["domain_level_rootdse"] = rootdse.number("domainFunctionality", -1)
        for name, step in (
            ("domain", self._domain), ("users", self._users), ("computers", self._computers),
            ("groups", self._groups), ("trusts", self._trusts), ("schema", self._schema),
            ("config", self._config), ("security descriptors", self._sds), ("pki", self._pki), ("psos", self._psos), ("gpo links", self._gpo_links),
            ("extra groups", self._extra_groups), ("gmsa", self._gmsas), ("ous", self._ous),
            ("gpos", self._gpos), ("object acls", self._object_sds),
            ("group changes", self._group_changes), ("userpassword", self._userpassword),
            ("pki oids", self._oid_links),
        ):
            try:
                step()
            except Exception as exc:
                snap.unavailable[name] = "%s: %s" % (type(exc).__name__, exc)
        if self.ldap.truncated:
            snap.unavailable["complete attribute values"] = (
                "The server cut multi-valued attributes of %d object(s), for example %s. "
                "Checks may miss values on these objects." % (
                    len(self.ldap.truncated), "; ".join(self.ldap.truncated[:3])))
        return snap

    # ---- datasets ---------------------------------------------------------------
    def _domain(self) -> None:
        entry = next(self.ldap.search(SearchQuery(
            self.base, "(objectClass=*)",
            ("objectSid", "msDS-Behavior-Version", "ms-DS-MachineAccountQuota",
             "minPwdLength", "pwdHistoryLength", "pwdProperties", "lockoutThreshold",
             "maxPwdAge", "minPwdAge", "lockoutDuration"), "base")))
        self.snap.domain.update({
            "sid": _sid(entry),
            "behavior": entry.number("msDS-Behavior-Version", -1),
            "maq": entry.number("ms-DS-MachineAccountQuota", 10),
            "min_pwd_length": entry.number("minPwdLength"),
            "pwd_history": entry.number("pwdHistoryLength"),
            "pwd_properties": entry.number("pwdProperties"),
            "lockout_threshold": entry.number("lockoutThreshold"),
            "lockout_duration_min": (interval_days(entry.number("lockoutDuration")) or 0) * 1440,
            "max_pwd_age_days": interval_days(entry.number("maxPwdAge")),
        })

    def _users(self) -> None:
        query = SearchQuery(self.base, "(&(objectCategory=person)(objectClass=user))",
                            USER_ATTRS)
        self.snap.users = [_principal(e) for e in self.ldap.search(query)]

    def _computers(self) -> None:
        query = SearchQuery(self.base, "(objectCategory=computer)", COMPUTER_ATTRS)
        self.snap.computers = [_principal(e, computer=True) for e in self.ldap.search(query)]

    def _group_dn(self, sid: str) -> tuple[str, str]:
        parts = sid.split("-")
        body = bytes([1, len(parts) - 3]) + int(parts[2]).to_bytes(6, "big")
        body += b"".join(int(p).to_bytes(4, "little") for p in parts[3:])
        entry = next(self.ldap.search(SearchQuery(
            self.base, "(objectSid=%s)" % sid_bytes_to_filter(body),
            ("sAMAccountName", "objectSid"))), None)
        return (entry.dn, entry.text("sAMAccountName")) if entry else ("", "")

    def _groups(self) -> None:
        domain_sid = self.snap.domain_sid
        for name, (kind, ident) in PRIVILEGED_GROUPS.items():
            sid = "%s-%s" % (domain_sid, ident) if kind == "rid" else ident
            if not domain_sid and kind == "rid":
                continue
            dn, _sam = self._group_dn(sid)
            if not dn:
                self.snap.groups[name] = {"sid": sid, "dn": "", "members": [], "exists": False}
                continue
            query = SearchQuery(
                self.base,
                "(&(|(objectCategory=person)(objectCategory=computer))"
                "(memberOf:%s:=%s))" % (IN_CHAIN, escape_filter_value(dn)),
                ("sAMAccountName", "objectSid", "userAccountControl", "objectClass",
                 "pwdLastSet", "servicePrincipalName", "adminCount", "lastLogonTimestamp"))
            members = []
            for entry in self.ldap.search(query):
                rec = _principal(entry)
                rec["is_computer"] = "computer" in {
                    (v if isinstance(v, str) else v.decode()).lower()
                    for v in entry.attributes.get("objectClass", ())}
                members.append(rec)
            self.snap.groups[name] = {"sid": sid, "dn": dn, "members": members, "exists": True}

    def _trusts(self) -> None:
        query = SearchQuery(
            "CN=System," + self.base, "(objectClass=trustedDomain)",
            ("trustPartner", "trustDirection", "trustType", "trustAttributes",
             "securityIdentifier", "whenChanged"), "onelevel")
        for entry in self.ldap.search(query):
            self.snap.trusts.append({
                "dn": entry.dn,
                "partner": entry.text("trustPartner"),
                "direction": entry.number("trustDirection"),
                "type": entry.number("trustType"),
                "attributes": entry.number("trustAttributes"),
                "changed": entry.text("whenChanged"),
            })

    def _schema(self) -> None:
        query = SearchQuery(
            self.schema_nc,
            "(|(lDAPDisplayName=ms-Mcs-AdmPwd)(lDAPDisplayName=msLAPS-Password))",
            ("lDAPDisplayName",), "onelevel")
        self.snap.schema_attributes = [e.text("lDAPDisplayName") for e in self.ldap.search(query)]

    def _config(self) -> None:
        base = "CN=Directory Service,CN=Windows NT,CN=Services," + self.config_nc
        entry = next(self.ldap.search(SearchQuery(
            base, "(objectClass=*)", ("dSHeuristics",), "base")), None)
        self.snap.config["dsheuristics"] = entry.text("dSHeuristics") if entry else ""
        rb = "CN=Recycle Bin Feature,CN=Optional Features," + base
        try:
            feature = next(self.ldap.search(SearchQuery(
                rb, "(objectClass=*)", ("msDS-EnabledFeatureBL",), "base")), None)
            self.snap.config["recycle_bin"] = bool(
                feature and feature.attributes.get("msDS-EnabledFeatureBL"))
        except Exception as exc:
            self.snap.unavailable["recycle bin"] = repr(exc)

    def _sds(self) -> None:
        sensitive = {"Domain root": self.base,
                     "AdminSDHolder": "CN=AdminSDHolder,CN=System," + self.base,
                     "Domain Controllers OU": "OU=Domain Controllers," + self.base}
        for name, group in self.snap.groups.items():
            if group.get("dn") and name in TIER0_GROUPS:
                sensitive["Group: " + name] = group["dn"]
        for label, dn in sensitive.items():
            try:
                entry = next(self.ldap.search(SearchQuery(
                    dn, "(objectClass=*)", ("nTSecurityDescriptor",), "base",
                    sd_flags=SD_OWNER | SD_DACL)), None)
                raw = entry.one("nTSecurityDescriptor") if entry else None
                if isinstance(raw, bytes):
                    self.snap.sds[label] = parse_security_descriptor(raw)
                    self.snap.sd_names[label] = dn
                else:
                    self.snap.unavailable["SD " + label] = "descriptor not readable"
            except Exception as exc:
                self.snap.unavailable["SD " + label] = "%s: %s" % (type(exc).__name__, exc)

    def _pki(self) -> None:
        services = "CN=Public Key Services,CN=Services," + self.config_nc

        def descriptor(entry: DirectoryEntry) -> SecurityDescriptor | None:
            raw = entry.one("nTSecurityDescriptor")
            return parse_security_descriptor(raw) if isinstance(raw, bytes) else None

        def strings(entry: DirectoryEntry, name: str) -> list[str]:
            return [v if isinstance(v, str) else v.decode("utf-8", "replace")
                    for v in entry.attributes.get(name, ())]

        cas = []
        for entry in self.ldap.search(SearchQuery(
                "CN=Enrollment Services," + services, "(objectClass=pKIEnrollmentService)",
                ("cn", "dnsHostName", "certificateTemplates", "nTSecurityDescriptor"),
                "onelevel", sd_flags=SD_OWNER | SD_DACL)):
            cas.append({"cn": entry.text("cn"), "dns": entry.text("dnsHostName"),
                        "templates": strings(entry, "certificateTemplates"),
                        "sd": descriptor(entry)})
        templates = []
        for entry in self.ldap.search(SearchQuery(
                "CN=Certificate Templates," + services, "(objectClass=pKICertificateTemplate)",
                ("cn", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
                 "msPKI-RA-Signature", "msPKI-Template-Schema-Version",
                 "msPKI-Minimal-Key-Size", "pKIExtendedKeyUsage", "nTSecurityDescriptor",
                 "msPKI-Certificate-Policy"),
                "onelevel", sd_flags=SD_OWNER | SD_DACL)):
            templates.append({
                "cn": entry.text("cn"), "name_flag": entry.number("msPKI-Certificate-Name-Flag") & 0xFFFFFFFF,
                "enroll_flag": entry.number("msPKI-Enrollment-Flag") & 0xFFFFFFFF,
                "ra_sigs": entry.number("msPKI-RA-Signature"),
                "schema": entry.number("msPKI-Template-Schema-Version", 1),
                "key_size": entry.number("msPKI-Minimal-Key-Size"),
                "ekus": strings(entry, "pKIExtendedKeyUsage"),
                "policies": strings(entry, "msPKI-Certificate-Policy"), "sd": descriptor(entry)})
        self.snap.pki = {"cas": cas, "templates": templates}

    def _psos(self) -> None:
        query = SearchQuery(
            "CN=Password Settings Container,CN=System," + self.base,
            "(objectClass=msDS-PasswordSettings)",
            ("cn", "msDS-MinimumPasswordLength", "msDS-PasswordComplexityEnabled",
             "msDS-PasswordReversibleEncryptionEnabled", "msDS-LockoutThreshold",
             "msDS-PasswordSettingsPrecedence", "msDS-PSOAppliesTo"), "onelevel")
        for entry in self.ldap.search(query):
            self.snap.psos.append({
                "cn": entry.text("cn"),
                "min_length": entry.number("msDS-MinimumPasswordLength"),
                "complexity": entry.text("msDS-PasswordComplexityEnabled").upper() == "TRUE",
                "reversible": entry.text("msDS-PasswordReversibleEncryptionEnabled").upper() == "TRUE",
                "lockout_threshold": entry.number("msDS-LockoutThreshold"),
                "precedence": entry.number("msDS-PasswordSettingsPrecedence"),
                "applies_to": len(entry.attributes.get("msDS-PSOAppliesTo", ())),
            })

    def _gpo_links(self) -> None:
        """Which GPOs are linked where. Only the domain root and Domain Controllers OU are read."""
        for name, dn in (("domain", self.base), ("dc_ou", "OU=Domain Controllers," + self.base)):
            entry = next(self.ldap.search(SearchQuery(dn, "(objectClass=*)", ("gPLink",), "base")), None)
            self.snap.gpo_links[name] = parse_gplink(entry.text("gPLink") if entry else "")

    # ---- v1.0 datasets ------------------------------------------------------------
    def _descriptor(self, dn: str) -> SecurityDescriptor | None:
        entry = next(self.ldap.search(SearchQuery(
            dn, "(objectClass=*)", ("nTSecurityDescriptor",), "base",
            sd_flags=SD_OWNER | SD_DACL)), None)
        raw = entry.one("nTSecurityDescriptor") if entry else None
        return parse_security_descriptor(raw) if isinstance(raw, bytes) else None

    def _extra_groups(self) -> None:
        """Groups that are not Tier 0 by SID but matter: DnsAdmins (by name) and
        Pre-Windows 2000 Compatible Access (direct members, incl. foreign principals)."""
        for label, flt in (
                ("Pre-Windows 2000 Compatible Access", "(objectSid=%s)" % sid_bytes_to_filter(
                    bytes([1, 2, 0, 0, 0, 0, 0, 5]) + (32).to_bytes(4, "little")
                    + (554).to_bytes(4, "little"))),
                ("DnsAdmins", "(&(objectClass=group)(sAMAccountName=DnsAdmins))")):
            entry = next(self.ldap.search(SearchQuery(
                self.base, flt, ("sAMAccountName", "member"))), None)
            members = []
            if entry is not None:
                members = [v if isinstance(v, str) else v.decode("utf-8", "replace")
                           for v in entry.attributes.get("member", ())]
            self.snap.extra_groups[label] = {"dn": entry.dn if entry else "", "members": members,
                                             "exists": entry is not None}

    def _gmsas(self) -> None:
        query = SearchQuery(self.base, "(objectClass=msDS-GroupManagedServiceAccount)",
                            ("sAMAccountName", "objectSid", "msDS-GroupMSAMembership",
                             "userAccountControl"))
        for entry in self.ldap.search(query):
            raw = entry.one("msDS-GroupMSAMembership")
            self.snap.gmsas.append({
                "dn": entry.dn, "sam": entry.text("sAMAccountName"), "sid": _sid(entry),
                "readers": parse_security_descriptor(raw) if isinstance(raw, bytes) and raw else None})

    def _ous(self) -> None:
        query = SearchQuery(self.base, "(objectClass=organizationalUnit)",
                            ("nTSecurityDescriptor", "gPLink"), sd_flags=SD_OWNER | SD_DACL)
        for entry in self.ldap.search(query):
            raw = entry.one("nTSecurityDescriptor")
            self.snap.ous.append({
                "dn": entry.dn, "links": parse_gplink(entry.text("gPLink")),
                "sd": parse_security_descriptor(raw) if isinstance(raw, bytes) else None})

    def _gpos(self) -> None:
        query = SearchQuery("CN=Policies,CN=System," + self.base,
                            "(objectClass=groupPolicyContainer)",
                            ("cn", "displayName", "nTSecurityDescriptor", "flags"), "onelevel",
                            sd_flags=SD_OWNER | SD_DACL)
        for entry in self.ldap.search(query):
            raw = entry.one("nTSecurityDescriptor")
            self.snap.gpos.append({
                "guid": entry.text("cn").upper(), "name": entry.text("displayName"), "dn": entry.dn,
                "flags": entry.number("flags"),
                "sd": parse_security_descriptor(raw) if isinstance(raw, bytes) else None})

    def _object_sds(self) -> None:
        """ACLs of each Tier 0 account and each DC computer object (takeover targets)."""
        targets: dict[str, str] = {}
        for name in TIER0_GROUPS:
            for member in self.snap.groups.get(name, {}).get("members", []):
                targets.setdefault(member["dn"], "tier0")
        for comp in self.snap.computers:
            if comp.get("is_dc"):
                targets[comp["dn"]] = "dc"
        for dn, kind in list(targets.items())[:2000]:
            try:
                sd = self._descriptor(dn)
            except Exception as exc:
                self.snap.unavailable["SD " + dn] = "%s: %s" % (type(exc).__name__, exc)
                continue
            if sd is not None:
                self.snap.object_sds[dn] = {"kind": kind, "sd": sd}

    def _group_changes(self) -> None:
        for name in TIER0_GROUPS:
            dn = self.snap.groups.get(name, {}).get("dn")
            if not dn:
                continue
            entry = next(self.ldap.search(SearchQuery(
                dn, "(objectClass=*)", ("msDS-ReplValueMetaData",), "base")), None)
            values = [v if isinstance(v, str) else v.decode("utf-8", "replace")
                      for v in (entry.attributes.get("msDS-ReplValueMetaData", ()) if entry else ())]
            for change in parse_repl_value_metadata(values):
                change["group"] = name
                self.snap.group_changes.append(change)

    def _userpassword(self) -> None:
        """Only the existence of a value is tested (in the filter); no value is requested."""
        query = SearchQuery(self.base, "(&(objectCategory=person)(|(userPassword=*)"
                            "(unixUserPassword=*)(unicodePwd=*)(msSFU30Password=*)))",
                            ("sAMAccountName",))
        self.snap.userpassword_accounts = [e.text("sAMAccountName") or e.dn
                                           for e in self.ldap.search(query)]

    def _oid_links(self) -> None:
        base = "CN=OID,CN=Public Key Services,CN=Services," + self.config_nc
        query = SearchQuery(base, "(msDS-OIDToGroupLink=*)",
                            ("cn", "displayName", "msPKI-Cert-Template-OID", "msDS-OIDToGroupLink"),
                            "onelevel")
        for entry in self.ldap.search(query):
            self.snap.oid_links.append({
                "oid": entry.text("msPKI-Cert-Template-OID"), "name": entry.text("displayName"),
                "group": entry.text("msDS-OIDToGroupLink")})
