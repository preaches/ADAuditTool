"""Rebuild the Phase 2 comparison and verification indexes from local rules."""

import json
import sys
from dataclasses import asdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from adsentinel.checks import all_checks  # noqa: E402

TOOLS = ("PingCastle", "Purple Knight", "BloodHound", "Locksmith", "ANSSI")


def compact(value: str) -> str:
    return "".join(ch for ch in value.casefold() if ch.isalnum())


def cell(value: str) -> str:
    return " ".join(value.split()).replace("|", "&#124;")


def main() -> None:
    active = [asdict(check.metadata) for check in all_checks()]
    active_path = ROOT / "rules" / "registered.yaml"
    active_path.write_text(json.dumps(active, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    paths = [active_path, *sorted(p for p in active_path.parent.glob("*.yaml") if p != active_path)]
    matrix = [
        "# Coverage matrix", "",
        f"Only the {len(active)} registered checks run in the current scanner. The remaining "
        "sections specify supplemental reviews for future evaluation. They contribute no "
        "points to scanner results. Related checks can cover overlapping control objectives.", "",
        "The registered definitions come from the Python registry. The supplemental files "
        "use the JSON subset of YAML. Rebuild this index with `python -B tools/index_catalogue.py`.", "",
        "Each row is a rule specification. A dash means the catalogue records no verified "
        "comparison for that tool. An entry marked NEEDS_VERIFICATION is a candidate. "
        "Similar controls may differ in population, thresholds or evidence requirements. "
        "Comparison sources include the [PingCastle crosswalk](https://pingcastle.com/PingCastleFiles/ad_hc_rules_list.html), "
        "[Semperis indicators](https://www.semperis.com/purple-knight/security-indicators/) "
        "and [Locksmith2](https://github.com/jakehildreth/Locksmith2).", "",
        "## Distinctive coverage", "",
        "Exclusive coverage has not been established for any rule. The recovery-owner "
        "controls include rehearsal, custody and backup evidence that a directory snapshot "
        "alone cannot supply. A claim of exclusivity would require versioned comparisons "
        "with all five tools.", "",
    ]
    questions = [
        "# Open questions", "",
        "Each entry below preserves a rule field that requires verification. A rule owner "
        "must resolve uncertain collection semantics before implementing that predicate. "
        "A pending external comparison affects attribution only.", "",
        "## Scope and evidence", "",
        "- Confirm effective permissions separately for allow-entry findings. Deny entries "
        "and group context can change the outcome.",
        "- Require a key algorithm before treating a certificate bit length as a weakness.",
        "- Qualify effective GPO precedence and filters before drawing conclusions about "
        "the settings applied to a particular DC.",
        "- Reconcile supplemental reviews with registered checks before enabling any new "
        "score contribution. Empty comparison lists mean no validated mapping is recorded.", "",
    ]
    for path in paths:
        rules = json.loads(path.read_text(encoding="utf-8-sig"))
        label = "Registered checks" if path == active_path else f"Supplemental reviews — {path.stem}"
        matrix.extend([f"## {label} ({len(rules)})", "",
                       "| Rule | Control | " + " | ".join(TOOLS) + " | Other |",
                       "| --- | --- | " + " | ".join("---" for _ in TOOLS) + " | --- |"])
        for rule in rules:
            groups: dict[str, list[str]] = {name: [] for name in (*TOOLS, "Other")}
            for entry in rule["equivalent_in"]:
                name = next((name for name in TOOLS if compact(name) in compact(entry)), "Other")
                groups[name].append(cell(entry))
            values = [rule["id"], cell(rule["title"])]
            values.extend("<br>".join(entries) or "—" for entries in groups.values())
            matrix.append("| " + " | ".join(values) + " |")
            pending = []
            for key, value in rule.items():
                entries = value if isinstance(value, list) else [value]
                for entry in entries:
                    if isinstance(entry, str) and "NEEDS_VERIFICATION" in entry:
                        pending.append(f"- **{key}** {entry}")
            if pending:
                questions.extend([f"## {rule['id']} · {rule['title']}", "", *pending, ""])
        matrix.append("")
    for name, lines in (("COVERAGE_MATRIX.md", matrix), ("OPEN_QUESTIONS.md", questions)):
        (ROOT / "docs" / name).write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
