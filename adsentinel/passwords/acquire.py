"""Automatic, hash-safe acquisition of duplicate-password groups.

Design decision (read this):
    This module does NOT extract or decrypt NT hashes itself. Shipping a
    self-contained NTDS.dit decryptor inside the exe would make the exe a full
    domain credential dumper. Instead we *orchestrate* two legitimate tools the
    operator already trusts:

        1. ntdsutil  -> built-in Windows command; makes an IFM (Install-From-
           Media) snapshot of the AD database. A supported, logged backup op.
        2. DSInternals -> free, SIGNED, Microsoft-MVP PowerShell module. Its
           Test-PasswordQuality does duplicate/empty/LM password detection
           entirely inside PowerShell.

    The NT hashes never enter this Python process. DSInternals returns only
    *account names* (duplicate groups, empty-password list, LM list), which we
    turn straight into a PasswordAnalysis. No hash is ever written to disk by
    this tool.

    In an offline environment DSInternals is deployed by copying its module
    folder (xcopy) — no install, no internet, no compiler, nothing permanent on
    the DC. Point --dsinternals-path at that folder.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from .analyze import PasswordAnalysis, SharedGroup


class AcquireError(RuntimeError):
    pass


def _is_windows() -> bool:
    return os.name == "nt"


def _run_powershell(script: str, timeout: int = 1800) -> str:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        raise AcquireError("PowerShell not found on this host")
    proc = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", script],
        capture_output=True, text=True, timeout=timeout,
    )
    if proc.returncode != 0:
        raise AcquireError(f"PowerShell failed (rc={proc.returncode}): "
                           f"{proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def create_ifm_snapshot(dest_dir: str) -> dict:
    """Run ntdsutil to create an IFM snapshot. Returns paths to the DB + hive.

    Only works on a Domain Controller, run with the required privileges. The
    operator is responsible for having that authority — this is their DC.
    """
    if not _is_windows():
        raise AcquireError("IFM snapshot can only be created on the DC (Windows)")
    os.makedirs(dest_dir, exist_ok=True)
    # ntdsutil "activate instance ntds" "ifm" "create full <dir>" quit quit
    script = (
        f'$d = {json.dumps(dest_dir)}; '
        f'ntdsutil "activate instance ntds" "ifm" "create full $d" "quit" "quit"'
    )
    _run_powershell(script, timeout=3600)
    db = os.path.join(dest_dir, "Active Directory", "ntds.dit")
    hive = os.path.join(dest_dir, "registry", "SYSTEM")
    if not os.path.exists(db):
        raise AcquireError(f"ntdsutil did not produce {db}")
    return {"db": db, "system_hive": hive, "dir": dest_dir}


_PS_DUP = r"""
param($ModulePath, $DbPath, $Hive)
Import-Module (Join-Path $ModulePath 'DSInternals.psd1') -ErrorAction Stop
$key = Get-BootKey -SystemHiveFilePath $Hive
$accts = Get-ADDBAccount -All -DBPath $DbPath -BootKey $key
$q = $accts | Test-PasswordQuality
# Emit ONLY names. No hashes leave PowerShell. We ask for duplicate groups
# (accounts sharing a password) and the empty-password list, nothing else.
[pscustomobject]@{
  DuplicateGroups = @($q.DuplicatePasswordGroups | ForEach-Object { ,@($_) })
  EmptyPassword   = @($q.EmptyPassword)
} | ConvertTo-Json -Depth 6 -Compress
"""


def duplicate_groups_via_dsinternals(db_path: str, system_hive: str,
                                     dsinternals_path: str,
                                     include_machines: bool = False) -> PasswordAnalysis:
    """Drive DSInternals Test-PasswordQuality offline. Returns names-only analysis."""
    if not _is_windows():
        raise AcquireError("DSInternals runs on Windows only")
    for p, what in ((db_path, "ntds.dit"), (system_hive, "SYSTEM hive"),
                    (dsinternals_path, "DSInternals module folder")):
        if not os.path.exists(p):
            raise AcquireError(f"{what} not found: {p}")

    with tempfile.NamedTemporaryFile("w", suffix=".ps1", delete=False,
                                     encoding="utf-8") as fh:
        fh.write(_PS_DUP)
        script_path = fh.name
    try:
        exe = shutil.which("powershell") or shutil.which("pwsh")
        if not exe:
            raise AcquireError("PowerShell not found")
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-File", script_path,
             "-ModulePath", dsinternals_path, "-DbPath", db_path, "-Hive", system_hive],
            capture_output=True, text=True, timeout=3600,
        )
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass

    if proc.returncode != 0:
        raise AcquireError(f"DSInternals failed: {proc.stderr.strip() or proc.stdout.strip()}")
    try:
        data = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError as exc:
        raise AcquireError(f"could not parse DSInternals output: {exc}")

    return _analysis_from_names(data, include_machines)


def _name_tail(n: str) -> str:
    n = str(n).strip()
    return n.split("\\", 1)[1] if "\\" in n else n


def _analysis_from_names(data: dict, include_machines: bool) -> PasswordAnalysis:
    res = PasswordAnalysis()

    def keep(name: str) -> bool:
        return include_machines or not _name_tail(name).endswith("$")

    groups = data.get("DuplicateGroups") or []
    counter = 0
    # largest groups first
    norm = []
    for g in groups:
        members = [_name_tail(m) for m in (g or []) if keep(m)]
        if len(members) >= 2:
            norm.append(sorted(members, key=str.lower))
    norm.sort(key=lambda m: (-len(m), m[0].lower() if m else ""))
    for members in norm:
        counter += 1
        res.shared_groups.append(SharedGroup(
            label=f"SP-{counter:03d}", members=members, size=len(members),
            includes_machines=any(m.endswith("$") for m in members),
        ))
        res.accounts_sharing += len(members)

    res.empty_password_accounts = [_name_tail(x) for x in (data.get("EmptyPassword") or []) if keep(x)]
    # mark empty-password groups
    empty = set(n.lower() for n in res.empty_password_accounts)
    for g in res.shared_groups:
        if all(m.lower() in empty for m in g.members):
            g.is_empty_password = True
    return res
