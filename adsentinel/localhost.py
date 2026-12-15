"""Read-only collectors for the machine the tool runs on (a domain controller).

Registry values are read with the standard library's winreg (query access only).
SYSVOL is walked with ordinary file reads. Nothing is written and no secret value
is retained: findings carry the relative path, a line number and a kind only.
"""

from __future__ import annotations

import csv
import io
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

# (hive-relative key, value name). Read from HKEY_LOCAL_MACHINE.
LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
NTDS = r"SYSTEM\CurrentControlSet\Services\NTDS\Parameters"
SMB = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
REGISTRY_VALUES: tuple[tuple[str, str], ...] = (
    (LSA, "LmCompatibilityLevel"), (LSA, "NoLMHash"), (LSA, "RunAsPPL"),
    (LSA, "RestrictAnonymous"), (LSA, "RestrictAnonymousSAM"),
    (LSA, "EveryoneIncludesAnonymous"), (LSA, "DsrmAdminLogonBehavior"),
    (LSA, "Authentication Packages"), (LSA, "Security Packages"),
    (LSA, "Notification Packages"),
    (r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", "UseLogonCredential"),
    (NTDS, "LDAPServerIntegrity"), (NTDS, "LdapEnforceChannelBinding"),
    (r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "FullSecureChannelProtection"),
    (SMB, "RequireSecuritySignature"), (SMB, "SMB1"),
    (r"SYSTEM\CurrentControlSet\Services\Spooler", "Start"),
    (r"SYSTEM\CurrentControlSet\Services\Kdc", "StrongCertificateBindingEnforcement"),
    (r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
)


def local_is_dc(reader: Callable[[str, str], Any] | None = None) -> bool:
    """True when this machine is a domain controller (ProductType 'LanmanNT'). Does not depend
    on the directory read succeeding."""
    if reader is None:
        if sys.platform != "win32":
            return False
        import winreg

        def reader(key: str, name: str) -> Any:  # type: ignore[misc]
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
                return winreg.QueryValueEx(handle, name)[0]
    try:
        value = reader(r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType")
    except OSError:
        return False
    return str(value).strip().lower() == "lanmannt"


def this_machine_is_dc(snap) -> bool:
    import socket
    local = socket.gethostname().split(".")[0].lower()
    return local_is_dc() or any(c.get("is_dc") and c["sam"].rstrip("$").lower() == local
                                for c in snap.computers)


def registry_key(key: str, name: str) -> str:
    return "HKLM\\%s|%s" % (key, name)


def read_registry(reader: Callable[[str, str], Any] | None = None) -> tuple[dict[str, Any], str]:
    """Return (values, unavailable_reason). Missing values are stored as None."""
    if reader is None:
        if sys.platform != "win32":
            return {}, "Registry is only readable on Windows"
        import winreg

        def reader(key: str, name: str) -> Any:  # type: ignore[misc]
            flags = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, flags) as handle:
                    return winreg.QueryValueEx(handle, name)[0]
            except FileNotFoundError:
                return None
    values = {}
    for key, name in REGISTRY_VALUES:
        try:
            values[registry_key(key, name)] = reader(key, name)
        except OSError:
            values[registry_key(key, name)] = None
    return values, ""


# ---- SYSVOL ------------------------------------------------------------------
_CPASSWORD = re.compile(r'cpassword\s*=\s*"([^"]+)"', re.IGNORECASE)
_CRED_LINE = re.compile(
    r"(?i)(?:\b(?:password|passwd|pwd|kennwort|passwort)\b\s*[:=]\s*[\"']?[^\s\"']{3,}"
    r"|-password\s+[\"']?[^\s\"']{3,}|net\s+use\b.*\s/user:\S+\s+\S{3,}"
    r"|ConvertTo-SecureString\s+[\"'][^\"']{3,}[\"']\s+-AsPlainText)")
SCRIPT_SUFFIXES = {".bat", ".cmd", ".ps1", ".vbs", ".ini", ".txt", ".config", ".xml", ".inf",
                   ".js", ".wsf", ".reg"}
GPP_FILES = {"groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml",
             "drives.xml", "printers.xml"}
MAX_FILE = 2_000_000
MAX_FILES = 300_000


def find_sysvol() -> Path | None:
    import os
    root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SYSVOL" / "sysvol"
    return root if root.is_dir() else None


def scan_sysvol(root: Path) -> list[dict[str, Any]]:
    """Find GPP passwords and credential-looking lines. Values are never returned."""
    findings: list[dict[str, Any]] = []
    seen = 0
    for path in root.rglob("*"):
        if seen >= MAX_FILES:
            findings.append({"kind": "scan-limit", "path": "", "line": 0})
            break
        try:
            if not path.is_file() or path.suffix.lower() not in SCRIPT_SUFFIXES:
                continue
            seen += 1
            if path.stat().st_size > MAX_FILE:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root))
        if path.name.lower() in GPP_FILES or path.suffix.lower() == ".xml":
            for match in _CPASSWORD.finditer(text):
                if match.group(1).strip():
                    findings.append({"kind": "gpp-cpassword", "path": rel,
                                     "line": text.count("\n", 0, match.start()) + 1})
        if path.suffix.lower() != ".xml" or path.name.lower() not in GPP_FILES:
            for number, line in enumerate(text.splitlines(), 1):
                if _CRED_LINE.search(line) and "cpassword" not in line.lower():
                    findings.append({"kind": "script-credential", "path": rel, "line": number})
    return findings


def _read_inf(path: Path) -> str:
    raw = path.read_bytes()
    for encoding in ("utf-16", "utf-8-sig", "cp1252"):
        try:
            text = raw.decode(encoding)
        except UnicodeError:
            continue
        if "[" in text:
            return text
    return ""


def parse_inf(text: str) -> dict[str, dict[str, str]]:
    """Parse the INI-like security template format into {section: {key: value}}."""
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].strip().lower(), {})
        elif current is not None and "=" in line:
            key, _, value = line.partition("=")
            current[key.strip()] = value.strip()
    return sections


def scan_gpo_templates(root: Path) -> list[dict[str, Any]]:
    """Read GptTmpl.inf of every GPO: password policy, user rights and security options."""
    result: list[dict[str, Any]] = []
    for path in root.rglob("GptTmpl.inf"):
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            sections = parse_inf(_read_inf(path))
        except OSError:
            continue
        guid = next((part for part in path.parts if part.startswith("{") and part.endswith("}")), "")
        rights = {k: [p.strip().lstrip("*") for p in v.split(",") if p.strip()]
                  for k, v in sections.get("privilege rights", {}).items()}
        result.append({"gpo": guid, "path": str(path.relative_to(root)),
                       "system_access": sections.get("system access", {}),
                       "rights": rights,
                       "registry": sections.get("registry values", {})})
    return result


def scan_audit_policies(root: Path) -> list[dict[str, Any]]:
    """Read the advanced audit policy (audit.csv) of every GPO. Keys are subcategory GUIDs."""
    result: list[dict[str, Any]] = []
    for path in root.rglob("audit.csv"):
        try:
            if path.stat().st_size > MAX_FILE:
                continue
            text = _read_inf_like(path)
        except OSError:
            continue
        settings: dict[str, int] = {}
        for row in csv.DictReader(io.StringIO(text)):
            guid = (row.get("Subcategory GUID") or "").strip().lower()
            try:
                value = int((row.get("Setting Value") or "").strip())
            except ValueError:
                continue
            if guid.startswith("{") and (row.get("Policy Target") or "System").strip() == "System":
                settings[guid] = value
        guid = next((part for part in path.parts if part.startswith("{") and part.endswith("}")), "")
        result.append({"gpo": guid, "path": str(path.relative_to(root)), "settings": settings})
    return result


def _read_inf_like(path: Path) -> str:
    raw = path.read_bytes()
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            text = raw.decode(encoding)
        except UnicodeError:
            continue
        if "Subcategory" in text:
            return text
    return ""
