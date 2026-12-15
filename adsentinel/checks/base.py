"""Check framework: declarative metadata + a function over the Snapshot."""

from __future__ import annotations

import importlib
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from ..core import (
    AffectedObject, BaseCheck, CheckMetadata, Evidence, Finding, Privilege, Severity, Status,
)
from ..snapshot import Snapshot

SCORE = {Severity.INFO: 0, Severity.LOW: 20, Severity.MEDIUM: 50, Severity.HIGH: 75,
         Severity.CRITICAL: 95}
MODULES = ("kerberos", "accounts", "privileged", "domain", "trusts", "acl", "pki", "dc", "gpo",
           "attack", "pki_ca", "hosts", "network", "passwords", "readiness", "paths")
DAY = 86400.0


@dataclass
class Result:
    status: Status
    text: str
    objects: list[tuple[str, str]] = field(default_factory=list)
    evidence: list[tuple[str, str, str]] = field(default_factory=list)


def passed(text: str) -> Result:
    return Result(Status.PASS, text)


def failed(text: str, objects: Iterable[tuple[str, str]] = (), evidence=()) -> Result:
    return Result(Status.FAIL, text, list(objects), list(evidence))


def warning(text: str, objects: Iterable[tuple[str, str]] = (), evidence=()) -> Result:
    return Result(Status.WARNING, text, list(objects), list(evidence))


def not_evaluated(text: str) -> Result:
    return Result(Status.NOT_EVALUATED, text)


def obj(record: dict[str, Any], note: str = "") -> tuple[str, str]:
    return (record.get("sam") or record.get("dn", ""), record.get("dn", "") + note)


def age_days(snap: Snapshot, timestamp: float | None) -> float | None:
    return None if timestamp is None else (snap.collected_at - timestamp) / DAY


class FnCheck(BaseCheck):
    def __init__(self, meta: CheckMetadata, fn: Callable[[Snapshot], Result],
                 needs: Sequence[str]) -> None:
        self._meta, self._fn, self.needs = meta, fn, tuple(needs)

    @property
    def metadata(self) -> CheckMetadata:
        return self._meta

    def run(self, context: Any) -> list[Finding]:  # context is a Snapshot
        snap: Snapshot = context
        if any(dataset in snap.skipped for dataset in self.needs):
            return []           # the operator did not select this module; no finding at all
        for dataset in self.needs:
            reason = snap.unavailable.get(dataset)
            if reason:
                return [self._finding(not_evaluated("Required data '%s' was not collected: %s"
                                                    % (dataset, reason)))]
        try:
            result = self._fn(snap)
        except Exception as exc:  # one broken check must never stop the scan
            return [self._finding(Result(Status.ERROR, "Check failed: %s: %s"
                                         % (type(exc).__name__, exc)))]
        return [self._finding(result)]

    def _finding(self, r: Result) -> Finding:
        return Finding(
            self._meta.id, r.status, r.text,
            tuple(AffectedObject(i, loc) for i, loc in r.objects),
            tuple(Evidence(*e) for e in r.evidence),
        )


_REGISTRY: list[FnCheck] = []


def check(id: str, title: str, category: str, severity: Severity, logic: str,
          fix: Sequence[str], *, needs: Sequence[str] = (), impact: str = "",
          fp: str = "", detect: str = "", refs: Sequence[str] = (),
          mitre: Sequence[str] = (), sources: Sequence[str] = (), maturity: int = 0,
          privilege: Privilege = Privilege.DOMAIN_USER, equivalent: Sequence[str] = (),
          ldap_filter: str | None = None):
    """Register a check. The decorated function receives the Snapshot."""
    level = maturity or {Severity.CRITICAL: 1, Severity.HIGH: 2, Severity.MEDIUM: 3,
                         Severity.LOW: 4, Severity.INFO: 5}[severity]

    def decorator(fn: Callable[[Snapshot], Result]) -> Callable[[Snapshot], Result]:
        meta = CheckMetadata(
            id=id, title=title, category=category, severity=severity,
            risk_score=SCORE[severity], maturity_level=level, requires_privilege=privilege,
            data_sources=tuple(sources) or tuple(needs) or ("snapshot",),
            ldap_filter=ldap_filter, logic=logic,
            false_positive_notes=fp or "Review the listed objects against their documented purpose.",
            impact_of_fix=impact or "Test the change on a pilot group before wide rollout.",
            remediation_steps=tuple(fix), remediation_script=None,
            detection_guidance=detect or "Review related directory change events.",
            references=tuple(refs), mitre_attack=tuple(mitre), equivalent_in=tuple(equivalent),
        )
        _REGISTRY.append(FnCheck(meta, fn, needs))
        return fn

    return decorator


def all_checks() -> list[FnCheck]:
    for name in MODULES:
        importlib.import_module("adsentinel.checks." + name)
    ids = [c.id for c in _REGISTRY]
    if len(ids) != len(set(ids)):
        raise RuntimeError("Duplicate check id")
    return sorted(_REGISTRY, key=lambda c: c.id)
