# ADSentinel safety case

## Phase 3 sign-in review

The desktop app uses the current Windows session by default. For explicit sign-in,
`signin.py` compares the supplied name with Windows' current SAM name or user principal name.
Only the canonical Windows account is passed to the transport. The console uses a private
prompt. Snapshot analysis skips the live connection entirely.

`transport_wldap32.py` requests Windows domain selection, disables referrals and automatic
reconnection, and requires signing and sealing on the default connection. Option failures
abort setup. An explicit sign-in permits one application bind attempt. A failed bind closes
the session. The connect timeout is ten seconds. Bind timing still depends on Windows.

The desktop clears the entry after submission. Mutable UTF-16 password storage is overwritten
after binding or early failure. Temporary strings in Python, Tk and Windows cannot be guaranteed
to have been erased. The application stores no credential in reports or saved snapshots.
Tests use simulated sign-in and a local snapshot. Live DC selection, effective session protection
and actual Windows authentication still require lab qualification.

## Scope and trust boundary

Phase 1 establishes the Python interfaces a future collector may use. A live transport, Windows authentication, a domain scan, and the release executable each need separate verification. The operator, installed Python package, and adapter implementation are trusted. A Python protocol describes a capability seen by application code. It cannot sandbox a hostile implementation.

## Code and access inventory

| Module | Operations inspected | Safety evidence |
| --- | --- | --- |
| `adsentinel/__init__.py` | Package declaration only | Import performs no domain, network, registry or file operation in application code. |
| `adsentinel/core.py` | Dataclasses, abstract check and collection contracts | Checks receive a local record stream and completeness information. A collector must sanitize sensitive values before constructing evidence. The data types themselves do not detect secrets. |
| `adsentinel/ldap_reader.py` | Calls the injected `SearchTransport.search_page`; delays between pages | No concrete LDAP client, socket or credentials are present. The exposed directory operation is search. The wrapper validates class and attribute projections, caps pages and page size, passes a timeout per request and rejects unsolicited fields. An adapter must enforce that timeout. |
| `tests/test_ldap_safety.py` | Reads local project Python files as text and parses their syntax trees; exercises in-memory transport fixtures | Tests have no directory endpoint. The build guard catches references to known write methods. Computed reflection, native binaries and third-party packages remain outside its proof. |

## Evidence required before live collection

| Boundary | Acceptance evidence |
| --- | --- |
| Operator identity | Verify the session uses the operator's Windows identity, never retries a failed credential, and requires validated TLS or negotiated signing and sealing. |
| Destinations | Pin queries to operator-approved internal directory servers. Disable automatic referrals and cross-domain retries. Validate any newly selected endpoint before connecting. |
| Domain operations | Review the concrete adapter and its imports. Trace only bind, bounded searches and disconnect during an authorized integration test. Exercise partial results and access denial. |
| Directory load | Confirm server and client timeouts, page delay, finite page and result budgets, cancellation, cursor release, and constrained memory use under realistic loads. |
| Other protocols | Independently review SMB, DNS and registry adapters before enabling them. Unavailable channels yield an explicit coverage gap. No service activation is necessary. |
| Local storage | Review cache, logs, reports, temporary paths and exception paths. Test for credential leakage, path traversal, UNC destinations, and redirection through Windows junctions. Keep security-sensitive exports under the selected output directory. |
| Remediation | Review script generation independently from collection. Execution is an explicit manual administrator action outside the tool. |

An unreadable source, truncated search or interrupted page sequence can support a statement about missing coverage. A successful assessment of the whole scope requires complete evidence.

## Gate 1 decision

A12 accepts the Phase 1 search-only interface design. Review included the package sources, architecture, five ADR drafts and test guard. The initial guard missed Windows LDAP write entry points. The reviewed revision covers their naming families and tests representative native references. All seven LDAP contract and guard tests passed using local fixtures on Python 3.12. Run `python -B -m unittest discover -s tests -v` from the repository root to reproduce the check. Gate 3 remains responsible for confirming the behavior of the eventual live adapter.

## Addendum: local collectors (v0.1)

| Source | Access | Why it is safe |
| --- | --- | --- |
| LDAP | Search only, approved attributes, paged and paced | No write method is bound or referenced; a test fails the build otherwise. Secret attributes are not on the approved list. |
| Registry (`winreg`) | `KEY_READ` on a fixed list of values | Query only; skipped when the machine is not a DC. |
| SYSVOL | File reads, size-capped | Findings contain path and line number only; secrets are never stored or reported. |
| Output | Operator-chosen folder | Refuses SYSVOL, NETLOGON, NTDS and Windows folders. |
| Load | Below-normal priority, 500-row pages, 100 ms between pages | Every LDAP query is written to `adsentinel.log` for SOC correlation. |

## Addendum: v1.0 remote host module

| Source | Access | Why it is safe |
| --- | --- | --- |
| Operator credentials | `LogonUserW(..., LOGON32_LOGON_NEW_CREDENTIALS)` token, impersonated per worker thread | Network-only identity (like `runas /netonly`); the local session is unchanged. The password stays in a mutable UTF-16 buffer that is overwritten after the LDAP bind, after `LogonUserW` and at the end of the scan. A wrong password fails the LDAP bind before any host is contacted. |
| Authentication | Negotiate to hosts addressed by FQDN | Kerberos is selected by Windows; NTLM only as Windows' own fallback. |
| SMB | Unauthenticated SMB2 and SMB1 NEGOTIATE (`hosts/smbproto.py`) | No session setup, no tree connect; the socket closes after the server's answer. |
| NetAPI | `NetShareEnum` (502/1), `NetLocalGroupGetMembers` (2), `NetWkstaUserEnum` (1) | Enumeration calls only. |
| Remote registry | `RegConnectRegistryW` + `RegOpenKeyExW(KEY_READ)` + `RegQueryValueExW` / `RegEnumKeyExW` | Read access only; the RemoteRegistry service is never started by the tool. |
| Named pipes | `WaitNamedPipeW` (200 ms) | Tests for existence; no pipe is opened. |
| AD CS web enrollment | One unauthenticated `GET /certsrv/` over HTTP and HTTPS | No credentials are sent; only the status code and `WWW-Authenticate` schemes are recorded. |
| Event logs | `wevtutil qe` with fixed XPath queries, capped at 20 000 events | Aggregated counts per client/account only; no event text is stored. |
| TLS | Raw ClientHello records | Handshake only; no application data. |
| Load | 16 parallel hosts by default, 4 s timeouts, below-normal priority | Bounded and configurable. |

Every host contact is written to `adsentinel.log`. Expect network logons (4624, logon type 3) from
the DC on each host, which the SOC can correlate with the scan window.
