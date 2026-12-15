"""Generate PowerShell remediation scripts from findings. The tool never runs them.

Every script is a dry run unless started with -Apply, exports the current state to a CSV
first, and is limited to the objects the scan reported. Names reach the script only through
single-quoted literals after validation.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from .core import Finding, Status

_BAD = re.compile(r"[\x00-\x1f]")
HEADER = """<#
 ADSentinel remediation script for {check}: {title}
 Generated {when}. REVIEW BEFORE USE.
 - Dry run by default. Add -Apply to make the change.
 - The current state is exported to a CSV beside this script first (your rollback reference).
 - Pilot on a few objects and read what may break: {impact}
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Apply)
$ErrorActionPreference = 'Stop'
if (-not $Apply) {{ $WhatIfPreference = $true; Write-Host 'DRY RUN: nothing will change. Use -Apply to execute.' }}
$backup = Join-Path $PSScriptRoot ('backup_{check}_' + (Get-Date -Format yyyyMMdd_HHmmss) + '.csv')
"""


def ps_quote(value: str) -> str:
    if _BAD.search(value):
        raise ValueError("Control characters are not allowed in object names")
    return "'" + value.replace("'", "''") + "'"


def _account_script(prop: str, getter: str, setter: str) -> Callable[[Finding], str]:
    def build(finding: Finding) -> str:
        dns = [ps_quote(o.location) for o in finding.affected_objects if o.location]
        return (
            "$targets = @(\n  " + ",\n  ".join(dns) + "\n)\n"
            "$targets | ForEach-Object { Get-ADUser -Identity $_ -Properties %s | "
            "Select-Object DistinguishedName, %s } | Export-Csv -Path $backup -NoTypeInformation\n"
            "foreach ($t in $targets) {\n"
            "  if ($PSCmdlet.ShouldProcess($t, '%s')) { %s -Identity $t }\n}\n" % (
                prop, prop, setter, getter))
    return build


def _registry_script(path: str, name: str, value: int, note: str) -> Callable[[Finding], str]:
    def build(finding: Finding) -> str:
        return (
            "# %s\n$path = %s\n$name = %s\n"
            "$current = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name\n"
            "[pscustomobject]@{Path=$path; Name=$name; Value=$current} | "
            "Export-Csv -Path $backup -NoTypeInformation\n"
            "if ($PSCmdlet.ShouldProcess(\"$path\\$name\", 'Set to %d')) {\n"
            "  New-Item -Path $path -Force | Out-Null\n"
            "  Set-ItemProperty -Path $path -Name $name -Value %d -Type DWord\n}\n"
            "Write-Host 'Run on each domain controller, in a maintenance window. A reboot or service "
            "restart may be needed.'\n" % (note, ps_quote(path), ps_quote(name), value, value))
    return build


def _maq(finding: Finding) -> str:
    return (
        "$domain = Get-ADDomain\n"
        "[pscustomobject]@{Domain=$domain.DistinguishedName; MachineAccountQuota=(Get-ADObject "
        "$domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'} | "
        "Export-Csv -Path $backup -NoTypeInformation\n"
        "if ($PSCmdlet.ShouldProcess($domain.DistinguishedName, 'Set MachineAccountQuota to 0')) {\n"
        "  Set-ADDomain -Identity $domain -Replace @{'ms-DS-MachineAccountQuota' = 0}\n}\n")


LSA = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
BUILDERS: dict[str, Callable[[Finding], str]] = {
    "ADS-DOM-001": _maq,
    "ADS-KRB-003": _account_script("DoesNotRequirePreAuth",
                                   "Set-ADAccountControl -DoesNotRequirePreAuth $false",
                                   "Require Kerberos preauthentication"),
    "ADS-ACC-001": _account_script("PasswordNotRequired", "Set-ADAccountControl -PasswordNotRequired $false",
                                   "Clear PASSWD_NOTREQD"),
    "ADS-DC-002": _registry_script(LSA, "NoLMHash", 1, "Stop storing LM hashes"),
    "ADS-DC-003": _registry_script(r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                                   "UseLogonCredential", 0, "Disable WDigest clear-text credentials"),
    "ADS-DC-004": _registry_script(LSA, "RunAsPPL", 1, "Enable LSA protection (reboot required)"),
}


def build_script(finding: Finding, title: str, impact: str, when: str) -> str | None:
    if finding.status not in (Status.FAIL, Status.WARNING) or finding.check_id not in BUILDERS:
        return None
    header = HEADER.format(check=finding.check_id, title=title, impact=impact, when=when)
    return header + BUILDERS[finding.check_id](finding)
