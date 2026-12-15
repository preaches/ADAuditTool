# Open questions

Each entry below preserves a rule field that requires verification. A rule owner must resolve uncertain collection semantics before implementing that predicate. A pending external comparison affects attribution only.

## Scope and evidence

- Confirm effective permissions separately for allow-entry findings. Deny entries and group context can change the outcome.
- Require a key algorithm before treating a certificate bit length as a weakness.
- Qualify effective GPO precedence and filters before drawing conclusions about the settings applied to a particular DC.
- Reconcile supplemental reviews with registered checks before enabling any new score contribution. Empty comparison lists mean no validated mapping is recorded.

## ADS-ACC-003 · Stale enabled user accounts

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACC-004 · Computer accounts with an old machine password

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACC-006 · Credential-looking text in description or info

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACC-007 · Privileged accounts that can be delegated

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACC-008 · Orphaned adminCount=1 accounts

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACL-001 · Principals with DCSync rights

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-ACL-002 · Dangerous rights on sensitive objects

- **equivalent_in** PingCastle:NEEDS_VERIFICATION
- **equivalent_in** PurpleKnight:NEEDS_VERIFICATION

## ADS-ACL-003 · Unexpected owner on sensitive objects

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-001 · NTLM compatibility level

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-003 · WDigest clear-text credentials

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-005 · LDAP signing requirement

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-006 · LDAP channel binding

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-011 · Print Spooler on the domain controller

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DC-012 · Strong certificate binding on the KDC

- **logic** StrongCertificateBindingEnforcement below 2. Behaviour on fully updated builds should be confirmed (NEEDS_VERIFICATION).

## ADS-DC-014 · Unexpected LSA authentication or notification packages

- **logic** Packages beyond the known defaults can indicate password filters or credential theft modules. The default list is NEEDS_VERIFICATION per OS build; review matches.

## ADS-DOM-001 · MachineAccountQuota is above zero

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-002 · Domain functional level

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-003 · Unsupported domain controller operating systems

- **logic** DCs running Windows Server 2012 R2 or older (FAIL: out of standard support). Windows Server 2016 is WARNING: its extended support ends in January 2027 (NEEDS_VERIFICATION of the exact date).
- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-004 · Minimum password length

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-005 · Account lockout policy

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-006 · Password complexity and reversible encryption

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-008 · Anonymous LDAP access allowed

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-009 · Only one writable domain controller

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DOM-010 · Fine-grained password policies

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-GPO-001 · Group Policy Preferences passwords

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-GPO-003 · Dangerous user rights for broad groups

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-GPO-004 · Weak settings defined in GPO security templates

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-GPO-005 · Advanced audit policy for domain controllers

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-KRB-001 · Kerberoastable privileged accounts

- **equivalent_in** PingCastle:NEEDS_VERIFICATION
- **equivalent_in** PurpleKnight:NEEDS_VERIFICATION

## ADS-KRB-002 · Kerberoastable user accounts

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-KRB-003 · AS-REP roastable accounts

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-KRB-005 · Constrained delegation to domain controllers or with protocol transition

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-KRB-008 · krbtgt password age

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-LAPS-001 · LAPS deployment and coverage

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-PKI-007 · ESC15: version 1 template with enrollee-supplied subject

- **logic** A published schema-version-1 template with 'Supply in the request' that low-privileged groups can enroll in (EKUwu, CVE-2024-49019). Whether the CAs are patched cannot be determined from AD (NEEDS_VERIFICATION).

## ADS-PRIV-001 · Number of Domain Admins

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-PRIV-002 · Schema Admins and Enterprise Admins membership

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-PRIV-003 · Operator groups are not empty

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-PRIV-005 · Disabled or stale accounts in privileged groups

- **equivalent_in** PingCastle:NEEDS_VERIFICATION

## ADS-DCH-004 · LDAP server signing

- **equivalent_in** Purple Knight:NEEDS_VERIFICATION

## ADS-DCH-022 · DC maintenance review for Netlogon secure channel updates

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for CVE-2020-1472. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.

## ADS-DCH-023 · DC maintenance review for print service security updates

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for PrintNightmare. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.

## ADS-DCH-024 · DC maintenance review for authentication relay mitigations

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for PetitPotam. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.

## ADS-DCH-025 · DC maintenance review for directory account validation updates

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for noPac. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.

## ADS-DCH-026 · DC maintenance review for certificate identity mapping updates

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for CVE-2022-26923. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.

## ADS-DCH-027 · DC maintenance review for directory relay hardening

- **logic** Compare the exact product, revision and prerequisites with a dated vendor-reviewed local advisory for KrbRelayUp. FAIL only for a proven missing required update or mitigation. NEEDS_VERIFICATION for the authoritative build and mitigation table. Return NOT_EVALUATED until supplied. Require complete, current evidence for the selected scope. Return NOT_EVALUATED for an unknown result.
