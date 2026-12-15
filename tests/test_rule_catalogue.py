"""Verify the Phase 2 catalogue against the frozen Phase 1 interfaces."""

import json
import re
import unittest
from dataclasses import asdict, fields
from pathlib import Path

from adsentinel.checks import all_checks
from adsentinel.core import CheckMetadata, Privilege, Severity, Status


ROOT = Path(__file__).resolve().parents[1]
SCORES = {"Info": 0, "Low": 20, "Medium": 50, "High": 75, "Critical": 95}


class CatalogueTests(unittest.TestCase):
    def test_registered_export_matches_scanner(self) -> None:
        path = ROOT / "rules/registered.yaml"
        actual = json.loads(path.read_text(encoding="utf-8"))
        expected = [asdict(check.metadata) for check in all_checks()]
        self.assertEqual(actual, json.loads(json.dumps(expected)))

    def test_metadata_and_documentation(self) -> None:
        matrix = (ROOT / "docs/COVERAGE_MATRIX.md").read_text(encoding="utf-8")
        questions = (ROOT / "docs/OPEN_QUESTIONS.md").read_text(encoding="utf-8")
        identifiers: list[str] = []
        expected = {field.name for field in fields(CheckMetadata)}
        for path in sorted((ROOT / "rules").glob("*.yaml")):
            rules = json.loads(path.read_text(encoding="utf-8-sig"))
            self.assertIsInstance(rules, list)
            for rule in rules:
                with self.subTest(path=path.name, check=rule["id"]):
                    self.assertEqual(set(rule), expected)
                    self.assertRegex(rule["id"], r"^ADS-[A-Z0-9]+-[0-9]{3}$")
                    identifiers.append(rule["id"])
                    self.assertEqual(SCORES[rule["severity"]], rule["risk_score"])
                    for key in ("title", "category", "logic", "impact_of_fix",
                                "false_positive_notes", "detection_guidance"):
                        self.assertIsInstance(rule[key], str)
                        self.assertTrue(rule[key].strip())
                    for key in ("data_sources", "remediation_steps", "references",
                                "mitre_attack", "equivalent_in"):
                        self.assertIsInstance(rule[key], list)
                        self.assertTrue(all(isinstance(x, str) and x.strip() for x in rule[key]))
                    for key in ("data_sources", "remediation_steps", "references"):
                        self.assertTrue(rule[key])
                    self.assertEqual(set(rule["status_values"]), {s.value for s in Status})
                    CheckMetadata(**{**rule, "severity": Severity(rule["severity"]),
                                     "requires_privilege": Privilege(rule["requires_privilege"])})
                    self.assertIn(rule["id"], matrix)
                    for field_name, value in rule.items():
                        entries = value if isinstance(value, list) else [value]
                        for item in entries:
                            if isinstance(item, str) and "NEEDS_VERIFICATION" in item:
                                section = questions.partition("## " + rule["id"] + " ")[2]
                                self.assertIn(f"- **{field_name}** {item}", section.split("\n## ")[0])
                    for source in rule["data_sources"]:
                        if source.startswith("OwnerReview:"):
                            self.assertTrue(source.startswith("OwnerReview:" + rule["id"] + "."))
        self.assertTrue(identifiers)
        self.assertEqual(len(identifiers), len(set(identifiers)))
        self.assertEqual(set(re.findall(r"\bADS-[A-Z0-9]+-\d{3}\b", matrix)), set(identifiers))
