"""Run checks over a snapshot and score the result (see docs/SCORING.md)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .checks import all_checks
from .core import CheckMetadata, Finding, Status
from .snapshot import Snapshot


@dataclass
class ScanResult:
    snapshot: Snapshot
    metadata: dict[str, CheckMetadata]
    findings: list[Finding]
    durations: dict[str, float] = field(default_factory=dict)

    def contribution(self, finding: Finding) -> float | None:
        score = self.metadata[finding.check_id].risk_score
        if finding.status == Status.FAIL:
            return float(score)
        if finding.status == Status.WARNING:
            return score / 2
        if finding.status == Status.PASS:
            return 0.0
        return None  # NOT_EVALUATED and ERROR leave the contribution unknown

    @property
    def category_scores(self) -> dict[str, float | None]:
        best: dict[str, float | None] = {}
        for f in self.findings:
            cat = self.metadata[f.check_id].category
            value = self.contribution(f)
            if value is None:
                best.setdefault(cat, None)
            else:
                best[cat] = max(value, best.get(cat) or 0.0)
        return best

    @property
    def global_score(self) -> float | None:
        defined = [v for v in self.category_scores.values() if v is not None]
        return max(defined) if defined else None

    @property
    def coverage(self) -> tuple[int, int]:
        done = sum(1 for f in self.findings if f.status in (Status.PASS, Status.FAIL, Status.WARNING))
        return done, len(self.findings)

    @property
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Status}
        for f in self.findings:
            out[f.status.value] += 1
        return out

    @property
    def maturity(self) -> str:
        attained = 0
        for level in range(1, 6):
            rules = [f for f in self.findings if self.metadata[f.check_id].maturity_level == level
                     and self.metadata[f.check_id].risk_score > 0]
            if not rules:
                break
            if all(f.status == Status.PASS for f in rules):
                attained = level
                continue
            if attained == 0:
                gap = any(f.status in (Status.FAIL, Status.WARNING) for f in rules)
                return "below level 1" if gap else "undetermined"
            break
        return "level %d" % attained if attained else "undetermined"


def run_checks(snapshot: Snapshot, only: set[str] | None = None) -> ScanResult:
    checks = all_checks()
    findings: list[Finding] = []
    durations: dict[str, float] = {}
    for check in checks:
        if only and check.id not in only:
            continue
        started = time.perf_counter()
        findings.extend(check.run(snapshot))
        durations[check.id] = time.perf_counter() - started
    return ScanResult(snapshot, {c.id: c.metadata for c in checks}, findings, durations)
