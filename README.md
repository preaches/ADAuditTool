# ADSentinel

**Read-only Active Directory security assessment for on-premises, offline environments.**
One self-contained `ADSentinel.exe` that you run on a domain controller. It needs no
installation, no internet, no agents and no third-party tools. Enter a username and password and it
audits the directory, then reaches every server and client from the DC over Kerberos. It writes a
professional HTML report, a JSON report and PowerShell fix scripts, and it never changes anything.

```
ADSentinel.exe                                   # opens the desktop window
ADSentinel.exe scan --username CORP\auditor --save-snapshot --out D:\Audit
```

![Dashboard](docs/img/dashboard.png)

## What it covers (118 checks)

| Area | Examples |
| --- | --- |
| **Kerberos** | Kerberoastable / AS-REP-roastable accounts, unconstrained, constrained and RBCD delegation, krbtgt age, shadow credentials, DES/RC4-only, **gMSA password readers** |
| **ACL attack paths** | DCSync rights, dangerous ACEs on the domain root, AdminSDHolder, the DC OU and Tier 0 groups, **control over Tier 0 accounts and DC objects**, **GPO edit rights where Tier 0 lives**, **BadSuccessor (dMSA) OU rights**, broad write on OUs |
| **AD CS** | ESC1-ESC4, ESC5, ESC9, ESC15, weak keys, plus **ESC6, ESC7, ESC11 and ESC16** (CA registry read remotely), **ESC8** (web enrollment probe), **ESC13** (issuance policy group links) |
| **Privileged access** | Tier 0 group size and hygiene, Protected Users, operators, **DnsAdmins**, **Pre-Windows 2000 Compatible Access**, **Tier 0 members added in the last 30 days** (replication metadata, no audit log needed) |
| **Accounts and domain** | Empty or readable passwords (**userPassword**), **pre-created computer accounts**, Guest, stale accounts, SID history, MAQ, password and lockout policy, FGPPs, functional level, recycle bin, dSHeuristics, LAPS, **unsupported OS on active computers** |
| **DC hardening** | NTLM level, LM hashes, WDigest, LSA protection, LDAP signing and channel binding, Zerologon enforcement, SMB signing and SMBv1, Spooler, KDC certificate binding, DSRM, LSA packages, LLMNR |
| **Group Policy / SYSVOL** | GPP passwords, credentials in scripts, dangerous user rights, weak security templates, advanced audit policy |
| **Servers and clients** (remote) | **SMB signing not required (relay targets), SMBv1, broadly writable shares, broad groups in local Administrators, the same principal as local admin everywhere, Tier 0 logons on lower tiers, services running as Tier 0 accounts, Print Spooler and WebClient exposure (coercion), WDigest, NTLMv1, remote UAC off, AlwaysInstallElevated, RDP without NLA, LSASS unprotected, LLMNR** |
| **TLS** | Raw-handshake TLS prober graded against **BSI TR-02102-2**. It detects SSL 3.0 / TLS 1.0 / RC4 / 3DES even where the local OpenSSL cannot offer them |
| **Hardening readiness** | From the DC's event logs: which clients still do **unsigned or clear-text LDAP binds**, **NTLMv1 logons** and **RC4 Kerberos tickets**, so you know what breaks before you enforce it |
| **Shared passwords** | Accounts that share a password (from a hash export or DSInternals). Only names are kept, never hashes |
| **Attack paths** | A graph of everything above that hands over Tier 0, the shortest path per principal, and a **minimum cut**: the smallest set of fixes that removes every path |

`ADSentinel.exe list-checks` lists them all. `ADSentinel.exe explain ADS-ACL-007` explains one.
[docs/CHECKS.md](docs/CHECKS.md) is the generated catalogue.

## Run it

1. Copy `ADSentinel.exe` to a domain controller (or an admin workstation; DC registry, SYSVOL and
   event checks then show as *not evaluated*).
2. Double-click it. On **New scan**, enter `DOMAIN\user` (or `user@domain.fqdn`) and the password,
   choose which computers to audit, and click **Start scan**. Leave both fields blank to use the
   current Windows session.
3. Read the **Dashboard**, drill into **Findings**, **Servers & clients** and **Attack paths**, or
   open `report.html`.

| Servers & clients | Findings | HTML report |
| --- | --- | --- |
| ![Hosts](docs/img/hosts.png) | ![Findings](docs/img/findings.png) | ![Report](docs/img/report.png) |

### How the remote host module authenticates

The typed account is used twice:

* for the LDAP bind (Negotiate with signing and sealing), and
* for a network-only logon token (`LogonUserW` with `LOGON32_LOGON_NEW_CREDENTIALS`, the same thing as
  `runas /netonly`). Each worker thread impersonates this token, so every SMB, RPC, remote-registry
  and named-pipe call to a host carries these credentials.

Hosts are always addressed by their **FQDN** from the directory, so Windows picks **Kerberos**. NTLM
is used only where Windows itself falls back to it. The password lives in a mutable buffer that is
overwritten after the scan. It is never written to a report, log or snapshot.

Per host the tool needs **TCP 445** from the DC. Shares, local Administrators, logged-on users and
registry data need **local admin** rights on the host. Registry data also needs the
**RemoteRegistry** service (trigger-start is enough). Hosts that cannot be reached or read are listed
in *Host collection coverage* and their checks are not counted as passed.

### Command line

```
ADSentinel.exe scan [--username DOMAIN\user] [--out DIR] [--save-snapshot]
                    [--hosts off|dcs|servers|all] [--host-days 60] [--host-workers 16]
                    [--tls off|dcs|servers|all] [--event-days 7]
                    [--hashfile export.txt | --dsinternals DIR --ifm-dir DIR]
ADSentinel.exe scan --fixture snapshot.json      # re-analyse offline, no connection
ADSentinel.exe diff old\report.json new\report.json
ADSentinel.exe list-checks | explain <ID> | ui
```

Exit codes: 0 no failures, 1 failures, 2 a Critical failure, 3 nothing could be evaluated.

## Safety

* **LDAP:** search only, on a fixed list of approved attributes. Password hashes, LAPS passwords
  and key material are never requested. `userPassword` is tested for existence in the filter only.
  A test fails the build if any LDAP write function is referenced.
* **Hosts:** only read APIs (`NetShareEnum`, `NetLocalGroupGetMembers`, `NetWkstaUserEnum`,
  `RegConnectRegistry` + `KEY_READ`, `WaitNamedPipe`) and an unauthenticated SMB NEGOTIATE.
  Nothing is installed, started or changed on any host. Every host contact is logged in
  `adsentinel.log` for SOC correlation. Expect 4624 network logons from the DC on each host.
* **Load:** below-normal priority, paged and paced LDAP, a bounded number of parallel host
  connections with timeouts.
* **Fix scripts** are written for review only and are never run by the tool.

See [docs/SAFETY_CASE.md](docs/SAFETY_CASE.md).

## Build the exe (on a build machine, never on the DC)

```powershell
.\build.ps1        # runs the tests, builds dist\ADSentinel.exe, smoke-tests it
```

There are no runtime dependencies beyond the Python standard library. Offline build: run
`pip download pyinstaller -d wheelhouse` on a connected machine and copy the folder over.

## Status

* 118 checks, all with a passing and a failing case in the tests. The remote collectors are tested
  against local fakes and a fake SMB server.
* **Validate in a lab first.** The Windows-only parts (wldap32 transport, `LogonUserW`
  impersonation, NetAPI, remote registry, wevtutil queries) could only be exercised against
  stand-ins during development. Run the first scans in a lab domain and compare the results with
  PingCastle, BloodHound and Locksmith.
* The shared-password module never extracts hashes itself. It reads an export you produced, or it
  drives the signed DSInternals module.
