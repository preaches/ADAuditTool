"""Which checks run, which data is collected for them, and saved scan profiles.

The window and the command line share this module. A scan only collects what the
selected checks need: no host is contacted when no host check is selected, the services
of each host are only enumerated when ADS-HOST-007 (or the attack-path graph) needs them,
and so on.
"""

from __future__ import annotations

import fnmatch
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

PROFILE_VERSION = 1

# Datasets filled by each optional collector, and the label shown for it.
SOURCES: dict[str, tuple[str, set[str]]] = {
    "hosts": ("Servers & clients", {"hosts", "ca config", "web enrollment"}),
    "tls": ("TLS", {"tls"}),
    "events": ("Event logs", {"events"}),
    "passwords": ("Passwords", {"passwords"}),
    "registry": ("DC registry", {"registry"}),
    "sysvol": ("SYSVOL", {"sysvol", "gpo_templates", "audit_policies"}),
}
ALWAYS = "Directory"

# Per-host readers and the checks that use them (ADS-PATH-001 uses them when present).
HOST_READERS: dict[str, set[str]] = {
    "shares": {"ADS-HOST-003"},
    "admins": {"ADS-HOST-004", "ADS-HOST-005", "ADS-PATH-001"},
    "sessions": {"ADS-HOST-006", "ADS-PATH-001"},
    "registry": {"ADS-HOST-007", "ADS-HOST-010", "ADS-HOST-011", "ADS-HOST-012", "ADS-HOST-013",
                 "ADS-HOST-014", "ADS-HOST-015", "ADS-HOST-016"},
    "services": {"ADS-HOST-007", "ADS-PATH-001"},
    "pipes": {"ADS-HOST-008", "ADS-HOST-009"},
    "adcs": {"ADS-PKI-009", "ADS-PKI-010", "ADS-PKI-011", "ADS-PKI-012", "ADS-PKI-013"},
}

PRESETS: dict[str, str] = {
    "Full assessment": "Every check, every module.",
    "Directory only": "Everything that is read from AD, the DC registry and SYSVOL. No host is contacted.",
    "Critical and High": "Only checks rated Critical or High, across all modules.",
    "Servers and clients": "Remote host checks plus the attack-path graph.",
    "AD CS": "All certificate services checks (ESC1-ESC16).",
    "Attack paths and Tier 0": "ACLs, delegation, Tier 0 hygiene and the attack-path graph.",
    "Hardening readiness": "DC hardening settings and what would break if you enforce them.",
}


def all_checks():
    from .checks import all_checks as _all
    return _all()


def source_of(check) -> str:
    """Label of the collector a check depends on (the first optional one it needs)."""
    for key, (label, datasets) in SOURCES.items():
        if set(check.needs) & datasets:
            return label
    return ALWAYS


def preset_ids(name: str, checks=None) -> set[str]:
    checks = checks if checks is not None else all_checks()
    ids = {c.id for c in checks}
    if name == "Full assessment":
        return ids
    if name == "Directory only":
        return {c.id for c in checks if source_of(c) in (ALWAYS, "DC registry", "SYSVOL")}
    if name == "Critical and High":
        return {c.id for c in checks if c.metadata.severity.value in ("Critical", "High")}
    if name == "Servers and clients":
        return {c.id for c in checks if c.id.startswith("ADS-HOST-")} | {"ADS-PATH-001"}
    if name == "AD CS":
        return {c.id for c in checks if c.id.startswith("ADS-PKI-")}
    if name == "Attack paths and Tier 0":
        return {c.id for c in checks if c.metadata.category in (
            "ACL and delegation", "Privileged access", "Kerberos", "Attack paths")}
    if name == "Hardening readiness":
        return {c.id for c in checks if c.id.startswith(("ADS-READY-", "ADS-DC-"))}
    raise ValueError("Unknown preset '%s'. Choose one of: %s" % (name, ", ".join(PRESETS)))


def match_ids(patterns: Iterable[str], checks=None) -> set[str]:
    """IDs matching patterns such as 'ADS-KRB-*', 'ads-acl-005' or a category name."""
    checks = checks if checks is not None else all_checks()
    out: set[str] = set()
    for raw in patterns:
        pattern = raw.strip()
        if not pattern:
            continue
        hits = {c.id for c in checks if fnmatch.fnmatch(c.id.lower(), pattern.lower())
                or c.metadata.category.lower() == pattern.lower()}
        if not hits:
            raise ValueError("No check matches '%s'." % pattern)
        out |= hits
    return out


def needed_sources(selected: set[str] | None, checks=None) -> set[str]:
    """Optional collectors (keys of SOURCES) that the selected checks need."""
    checks = checks if checks is not None else all_checks()
    chosen = [c for c in checks if selected is None or c.id in selected]
    out = set()
    for key, (_label, datasets) in SOURCES.items():
        if any(set(c.needs) & datasets for c in chosen):
            out |= {key}
    return out


def host_readers(selected: set[str] | None) -> dict[str, bool]:
    return {name: selected is None or bool(ids & selected) for name, ids in HOST_READERS.items()}


@dataclass
class Profile:
    """Everything a scan can be told. Saved as JSON; the password is never part of it."""
    name: str = "Custom"
    checks: list[str] = field(default_factory=list)     # empty = all checks
    username: str = ""
    hosts: str = "all"                                  # off | dcs | servers | all
    host_days: int = 60
    host_workers: int = 16
    host_timeout: float = 4.0
    max_hosts: int = 5000
    include: str = ""                                   # host name patterns, comma separated
    exclude: str = ""
    ou: str = ""                                        # only computers whose DN contains this
    tls: str = "servers"                                # off | dcs | servers | all
    tls_ports: str = ""                                 # e.g. "443,636,3389"; empty = per role
    event_days: int = 7
    hashfile: str = ""
    save_snapshot: bool = True
    out_root: str = ""
    page_size: int = 500
    delay: float = 0.1

    def to_json(self) -> str:
        return json.dumps({"adsentinel_profile": PROFILE_VERSION, **asdict(self)}, indent=2)

    @classmethod
    def from_json(cls, text: str) -> "Profile":
        data = json.loads(text)
        if not isinstance(data, dict) or "adsentinel_profile" not in data:
            raise ValueError("This is not an ADSentinel profile.")
        known = {f.name for f in fields(cls)}
        profile = cls(**{k: v for k, v in data.items() if k in known})
        profile.validate()
        return profile

    def validate(self) -> None:
        if self.hosts not in ("off", "dcs", "servers", "all") or self.tls not in ("off", "dcs", "servers", "all"):
            raise ValueError("hosts and tls must be off, dcs, servers or all.")
        if not 1 <= int(self.host_workers) <= 64:
            raise ValueError("Parallel connections must be between 1 and 64.")
        if not 0.5 <= float(self.host_timeout) <= 60:
            raise ValueError("Timeout must be between 0.5 and 60 seconds.")
        if int(self.host_days) < 1 or int(self.event_days) < 0:
            raise ValueError("Days must be positive.")
        parse_ports(self.tls_ports)
        if self.checks:
            unknown = set(self.checks) - {c.id for c in all_checks()}
            if unknown:
                raise ValueError("Unknown check id(s): %s" % ", ".join(sorted(unknown)))

    def save(self, path: Path) -> None:
        Path(path).write_text(self.to_json(), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "Profile":
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


def parse_ports(text: str) -> tuple[int, ...]:
    out = []
    for part in (text or "").replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if not part.isdigit() or not 1 <= int(part) <= 65535:
            raise ValueError("'%s' is not a TCP port." % part)
        out.append(int(part))
    return tuple(dict.fromkeys(out))


def host_matches(computer: dict[str, Any], include: str, exclude: str, ou: str) -> bool:
    names = [(computer.get("dns") or "").lower(), (computer.get("sam") or "").rstrip("$").lower()]
    inc = [p.strip().lower() for p in include.split(",") if p.strip()]
    exc = [p.strip().lower() for p in exclude.split(",") if p.strip()]
    if inc and not any(fnmatch.fnmatch(n, p) for n in names for p in inc):
        return False
    if any(fnmatch.fnmatch(n, p) for n in names for p in exc):
        return False
    if ou.strip() and ou.strip().lower() not in (computer.get("dn") or "").lower():
        return False
    return True
