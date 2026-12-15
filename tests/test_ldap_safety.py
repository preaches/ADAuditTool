"""Phase 1 source guard and transport contract regression tests."""

import ast
from pathlib import Path
import re
import unittest

from adsentinel.ldap_reader import (
    APPROVED_ATTRIBUTES, DirectoryEntry, ReadOnlyLDAP, SearchQuery, escape_filter_value,
)


ROOT = Path(__file__).resolve().parents[1]
# Conservative whole-project denylist, including references saved for later calls.
WRITE_NAMES = frozenset({
    "add", "modify", "delete", "modify_dn", "modify_password", "modify_passwd",
    "modify_increment", "add_members_to_groups", "remove_members_from_groups",
    "unlock_account", "extended", "extended_operation", "extended_operation_s",
    "extop", "extop_s",
    "ldap_add_ext_s", "ldap_modify_ext_s", "ldap_delete_ext_s", "ldap_rename_ext_s",
})


def forbidden(name: str) -> bool:
    return name.lower() in WRITE_NAMES or re.fullmatch(
        r"ldap_(?:add|modify|delete|rename|modrdn2?|extended_operation)(?:_ext)?(?:_s)?[aw]?",
        name, re.IGNORECASE,
    ) is not None


def violations(source: str) -> list[int]:
    lines = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and forbidden(node.attr):
            lines.append(node.lineno)
        if isinstance(node, ast.ImportFrom):
            if any(forbidden(alias.name) for alias in node.names):
                lines.append(node.lineno)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "getattr" and len(node.args) >= 2:
                key = node.args[1]
                if isinstance(key, ast.Constant) and forbidden(str(key.value)):
                    lines.append(node.lineno)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            if forbidden(str(node.slice.value)):
                lines.append(node.lineno)
    return lines


class PagedTransport:
    def __init__(self, pages, attrs=("objectClass",)) -> None:
        self.pages_data, self.requested = pages, 0
        self.attrs = attrs

    def pages(self, query, *, page_size, timeout):
        for page in self.pages_data:
            self.requested += 1
            yield tuple(DirectoryEntry("CN=x", {a: ("v",) for a in self.attrs}) for _ in range(page))


class LDAPSafetyTests(unittest.TestCase):
    def test_project_has_no_write_method_references(self) -> None:
        problems = []
        for path in ROOT.rglob("*.py"):
            if any(part in {".git", ".venv", "venv", "build", "dist", "vendor"}
                   for part in path.relative_to(ROOT).parts):
                continue
            for line in violations(path.read_text(encoding="utf-8-sig")):
                problems.append(f"{path.relative_to(ROOT)}:{line}")
        self.assertEqual(problems, [])

    def test_guard_detects_calls_aliases_and_literal_reflection(self) -> None:
        for source in ("conn.modify()", "op = conn.delete",
                       "from ldap3 import modify_dn as move", "getattr(conn, 'add')",
                       "dll.ldap_delete_ext_sW", "dll['ldap_modrdn2_sA']",
                       "conn.extend.microsoft.unlock_account", "dll.ldap_extended_operation_sW",
                       "conn.extop_s()", "conn.extended()"):
            self.assertTrue(violations(source), source)

    def test_secret_attributes_are_never_approved(self) -> None:
        for name in ("unicodePwd", "ntPwdHistory", "supplementalCredentials", "ms-Mcs-AdmPwd",
                     "msLAPS-Password", "msLAPS-EncryptedPassword", "userPassword"):
            self.assertNotIn(name, APPROVED_ATTRIBUTES)
            with self.assertRaises(ValueError):
                SearchQuery("DC=x", "(objectClass=*)", (name,))

    def test_query_validation(self) -> None:
        with self.assertRaises(ValueError):
            SearchQuery("DC=x", "objectClass=*", ("cn",))            # not a filter
        with self.assertRaises(ValueError):
            SearchQuery("DC=x", "(cn=a)(cn=b", ("cn",))              # unbalanced
        with self.assertRaises(ValueError):
            SearchQuery("DC=x", "(cn=a)", ("cn",), scope="sideways")
        with self.assertRaises(ValueError):
            SearchQuery("DC=x", "(cn=a)", ("cn",), sd_flags=4)       # needs the SD attribute
        SearchQuery("DC=x", "(cn=a)", ("nTSecurityDescriptor",), sd_flags=5)

    def test_filter_escaping(self) -> None:
        self.assertEqual(escape_filter_value("a*(b)\\"), "a\\2a\\28b\\29\\5c")

    def test_search_is_lazy_and_paged(self) -> None:
        transport = PagedTransport([2, 1])
        entries = ReadOnlyLDAP(transport, delay=0, page_size=5).search(
            SearchQuery("DC=x", "(objectClass=*)", ("objectClass",)))
        self.assertEqual(transport.requested, 0)
        self.assertEqual(len(list(entries)), 3)

    def test_page_limit_marks_incomplete_search(self) -> None:
        reader = ReadOnlyLDAP(PagedTransport([1, 1, 1]), delay=0, max_pages=2)
        with self.assertRaises(RuntimeError):
            list(reader.search(SearchQuery("DC=x", "(objectClass=*)", ("objectClass",))))

    def test_oversized_page_and_unsolicited_attribute_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            list(ReadOnlyLDAP(PagedTransport([9]), delay=0, page_size=5).search(
                SearchQuery("DC=x", "(objectClass=*)", ("objectClass",))))
        with self.assertRaises(ValueError):
            list(ReadOnlyLDAP(PagedTransport([1], attrs=("cn",)), delay=0).search(
                SearchQuery("DC=x", "(objectClass=*)", ("objectClass",))))

    def test_attribute_names_are_matched_without_case(self) -> None:
        """AD answers ms-DS-CreatorSID as mS-DS-CreatorSID (the schema spelling)."""
        class SchemaCase:
            def pages(self, query, *, page_size, timeout):
                yield (DirectoryEntry("CN=pc", {"mS-DS-CreatorSID": (b"x",), "SAMACCOUNTNAME": ("pc$",),
                                                "member;range=0-1": ("a",)}),)
        entry = next(ReadOnlyLDAP(SchemaCase(), delay=0).search(
            SearchQuery("DC=x", "(objectClass=*)", ("ms-DS-CreatorSID", "sAMAccountName", "member"))))
        self.assertEqual(entry.one("ms-DS-CreatorSID"), b"x")
        self.assertEqual(entry.text("sAMAccountName"), "pc$")
        self.assertEqual(entry.attributes["member"], ("a",))

    def test_invalid_limits(self) -> None:
        with self.assertRaises(ValueError):
            ReadOnlyLDAP(PagedTransport([]), timeout=float("nan"))
        with self.assertRaises(ValueError):
            ReadOnlyLDAP(PagedTransport([]), page_size=0)


if __name__ == "__main__":
    unittest.main()
