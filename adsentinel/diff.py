"""Compare two report.json files. Unknown results are never reported as fixed or new."""

from __future__ import annotations

import json
from pathlib import Path

BAD = {"FAIL", "WARNING"}
UNKNOWN = {"NOT_EVALUATED", "ERROR"}


def _load(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {f["id"]: f for f in data["findings"]}


def compare(old_path: Path, new_path: Path) -> str:
    old, new = _load(old_path), _load(new_path)
    sections: dict[str, list[str]] = {k: [] for k in
                                      ("New problems", "Fixed", "Changed objects", "Still open",
                                       "Cannot compare (not evaluated in one scan)")}
    for cid in sorted(set(old) | set(new)):
        a, b = old.get(cid), new.get(cid)
        title = (b or a)["title"]
        label = "%s %s" % (cid, title)
        if a is None or b is None:
            sections["Cannot compare (not evaluated in one scan)"].append(
                "%s (check exists in only one scan)" % label)
        elif a["status"] in UNKNOWN or b["status"] in UNKNOWN:
            sections["Cannot compare (not evaluated in one scan)"].append(
                "%s: %s -> %s" % (label, a["status"], b["status"]))
        elif a["status"] not in BAD and b["status"] in BAD:
            sections["New problems"].append("%s: %s" % (label, b["status"]))
        elif a["status"] in BAD and b["status"] not in BAD:
            sections["Fixed"].append(label)
        elif a["status"] in BAD and b["status"] in BAD:
            before = {x["id"] for x in a["affected"]}
            after = {x["id"] for x in b["affected"]}
            if before != after:
                sections["Changed objects"].append("%s: +%d new, -%d gone" % (
                    label, len(after - before), len(before - after)))
                sections["Changed objects"] += ["    + " + x for x in sorted(after - before)[:20]]
                sections["Changed objects"] += ["    - " + x for x in sorted(before - after)[:20]]
            else:
                sections["Still open"].append(label)
    lines = ["# Scan comparison", "", "Old: %s" % old_path.name, "New: %s" % new_path.name, ""]
    for name, rows in sections.items():
        lines += ["## %s (%d)" % (name, sum(1 for r in rows if not r.startswith("    "))), ""]
        lines += ["- " + r if not r.startswith("    ") else r for r in rows] or ["- none"]
        lines.append("")
    return "\n".join(lines)
