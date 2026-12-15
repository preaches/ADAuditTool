# Coverage matrix

Only the 118 registered checks run in the current scanner. The remaining sections specify supplemental reviews for future evaluation. They contribute no points to scanner results. Related checks can cover overlapping control objectives.

The registered definitions come from the Python registry. The supplemental files use the JSON subset of YAML. Rebuild this index with `python -B tools/index_catalogue.py`.

Each row is a rule specification. A dash means the catalogue records no verified comparison for that tool. An entry marked NEEDS_VERIFICATION is a candidate. Similar controls may differ in population, thresholds or evidence requirements. Comparison sources include the [PingCastle crosswalk](https://pingcastle.com/PingCastleFiles/ad_hc_rules_list.html), [Semperis indicators](https://www.semperis.com/purple-knight/security-indicators/) and [Locksmith2](https://github.com/jakehildreth/Locksmith2).

## Distinctive coverage

Exclusive coverage has not been established for any rule. The recovery-owner controls include rehearsal, custody and backup evidence that a directory snapshot alone cannot supply. A claim of exclusivity would require versioned comparisons with all five tools.

## Registered checks (118)

| Rule | Control | PingCastle | Purple Knight | BloodHound | Locksmith | ANSSI | Other |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ADS-ACC-001 | Accounts that may have an empty password | PingCastle:S-PwdNotRequired | — | — | — | — | — |
| ADS-ACC-002 | Privileged accounts with non-expiring passwords | PingCastle:S-PwdNeverExpires | — | — | — | — | — |
| ADS-ACC-003 | Stale enabled user accounts | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACC-004 | Computer accounts with an old machine password | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACC-005 | SID history present | PingCastle:S-SIDHistory | — | — | — | ANSSI:vuln3_sidhistory_present | — |
| ADS-ACC-006 | Credential-looking text in description or info | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACC-007 | Privileged accounts that can be delegated | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACC-008 | Orphaned adminCount=1 accounts | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACC-009 | Privileged accounts missing from Protected Users | PingCastle:P-ProtectedUsers | — | — | — | ANSSI:vuln3_protected_users | — |
| ADS-ACC-010 | Hidden privilege through primaryGroupID | — | — | — | — | — | — |
| ADS-ACC-011 | Built-in Administrator password age | — | — | — | — | — | — |
| ADS-ACC-012 | Guest account enabled | PingCastle:A-Guest | — | — | — | — | — |
| ADS-ACC-013 | Readable password attributes (userPassword and similar) | PingCastle:A-UnixPwd | — | — | — | — | — |
| ADS-ACC-014 | Pre-created computer accounts with a predictable password | — | — | — | — | — | — |
| ADS-ACL-001 | Principals with DCSync rights | PingCastle:NEEDS_VERIFICATION | — | BloodHound:DCSync edge | — | — | — |
| ADS-ACL-002 | Dangerous rights on sensitive objects | PingCastle:NEEDS_VERIFICATION | PurpleKnight:NEEDS_VERIFICATION | BloodHound:GenericAll/WriteDacl edges | — | — | — |
| ADS-ACL-003 | Unexpected owner on sensitive objects | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-ACL-004 | GPO edit rights for non-Tier 0 principals | — | — | BloodHound:GPLink + GenericWrite | — | — | — |
| ADS-ACL-005 | Control over Tier 0 accounts | — | — | BloodHound:GenericAll/ForceChangePassword/AddKeyCredentialLink edges | — | — | — |
| ADS-ACL-006 | Control over domain controller computer objects | — | — | BloodHound:AddKeyCredentialLink / WriteAccountRestrictions | — | — | — |
| ADS-ACL-007 | dMSA creation rights (BadSuccessor) | — | — | — | — | — | — |
| ADS-ACL-008 | Broad groups with write access to OUs | — | — | — | — | — | — |
| ADS-COMP-001 | Active computers on unsupported Windows versions | PingCastle:S-OS-* | — | — | — | — | — |
| ADS-DC-001 | NTLM compatibility level | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DC-002 | LM hash storage | — | — | — | — | — | — |
| ADS-DC-003 | WDigest clear-text credentials | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DC-004 | LSA protection (RunAsPPL) | — | — | — | — | — | — |
| ADS-DC-005 | LDAP signing requirement | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DC-006 | LDAP channel binding | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DC-007 | Netlogon secure channel enforcement (Zerologon) | — | — | — | — | — | — |
| ADS-DC-008 | SMB signing required on the DC | — | — | — | — | — | — |
| ADS-DC-009 | SMBv1 server enabled | — | — | — | — | — | — |
| ADS-DC-010 | Anonymous enumeration restrictions | — | — | — | — | — | — |
| ADS-DC-011 | Print Spooler on the domain controller | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DC-012 | Strong certificate binding on the KDC | — | — | — | — | — | — |
| ADS-DC-013 | DSRM administrator logon behaviour | — | — | — | — | — | — |
| ADS-DC-014 | Unexpected LSA authentication or notification packages | — | — | — | — | — | — |
| ADS-DC-015 | LLMNR enabled | — | — | — | — | — | — |
| ADS-DOM-001 | MachineAccountQuota is above zero | PingCastle:NEEDS_VERIFICATION | — | — | — | ANSSI:vuln4_user_accounts_machineaccountquota | — |
| ADS-DOM-002 | Domain functional level | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-003 | Unsupported domain controller operating systems | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-004 | Minimum password length | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-005 | Account lockout policy | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-006 | Password complexity and reversible encryption | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-007 | AD Recycle Bin | — | — | — | — | — | — |
| ADS-DOM-008 | Anonymous LDAP access allowed | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-009 | Only one writable domain controller | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-010 | Fine-grained password policies | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-DOM-011 | Operator groups excluded from AdminSDHolder | — | — | — | — | — | — |
| ADS-GPO-001 | Group Policy Preferences passwords | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-GPO-002 | Credential-looking lines in SYSVOL scripts | — | — | — | — | — | — |
| ADS-GPO-003 | Dangerous user rights for broad groups | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-GPO-004 | Weak settings defined in GPO security templates | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-GPO-005 | Advanced audit policy for domain controllers | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-HOST-001 | SMB signing not required | — | — | — | — | — | NetExec:--gen-relay-list |
| ADS-HOST-002 | SMBv1 enabled on hosts | — | — | — | — | — | — |
| ADS-HOST-003 | Shares writable or readable by broad groups | — | — | — | — | — | — |
| ADS-HOST-004 | Broad groups in local Administrators | — | — | BloodHound:AdminTo | — | — | — |
| ADS-HOST-005 | Same domain principal is local admin on many hosts | — | — | — | — | — | — |
| ADS-HOST-006 | Tier 0 accounts logged on to lower-tier hosts | — | — | BloodHound:HasSession | — | — | — |
| ADS-HOST-007 | Services running as domain accounts | — | — | — | — | — | — |
| ADS-HOST-008 | Print Spooler exposed (authentication coercion) | — | — | — | — | — | — |
| ADS-HOST-009 | WebClient running (HTTP coercion and relay) | — | — | — | — | — | — |
| ADS-HOST-010 | WDigest stores clear-text passwords | — | — | — | — | — | — |
| ADS-HOST-011 | NTLMv1 / LM accepted on hosts | — | — | — | — | — | — |
| ADS-HOST-012 | Remote UAC disabled for local accounts | — | — | — | — | — | — |
| ADS-HOST-013 | AlwaysInstallElevated policy | — | — | — | — | — | — |
| ADS-HOST-014 | RDP without Network Level Authentication | — | — | — | — | — | — |
| ADS-HOST-015 | LSA protection and Credential Guard on servers | — | — | — | — | — | — |
| ADS-HOST-016 | LLMNR not disabled by policy | — | — | — | — | — | — |
| ADS-HOST-017 | Host collection coverage | — | — | — | — | — | — |
| ADS-KRB-001 | Kerberoastable privileged accounts | PingCastle:NEEDS_VERIFICATION | PurpleKnight:NEEDS_VERIFICATION | — | — | — | — |
| ADS-KRB-002 | Kerberoastable user accounts | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-KRB-003 | AS-REP roastable accounts | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-KRB-004 | Unconstrained delegation | PingCastle:P-UnconstrainedDelegation | — | — | — | — | — |
| ADS-KRB-005 | Constrained delegation to domain controllers or with protocol transition | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-KRB-006 | Resource-based constrained delegation on DCs or privileged accounts | — | — | — | — | — | — |
| ADS-KRB-007 | DES-only or reversible password encryption | PingCastle:S-DesEnabled<br>PingCastle:A-ReversiblePwd | — | — | — | — | — |
| ADS-KRB-008 | krbtgt password age | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-KRB-009 | Shadow credentials (msDS-KeyCredentialLink) | — | — | — | — | — | — |
| ADS-KRB-010 | Service accounts without AES advertised | PingCastle:S-AesNotEnabled | — | — | — | ANSSI:vuln3_kerberos_properties_encryption | — |
| ADS-KRB-011 | gMSA passwords readable by broad or non-Tier 0 principals | — | — | BloodHound:ReadGMSAPassword | — | — | — |
| ADS-LAPS-001 | LAPS deployment and coverage | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-NET-001 | Legacy TLS/SSL protocol versions enabled | — | — | — | — | — | testssl.sh |
| ADS-NET-002 | TLS configuration not BSI TR-02102-2 compliant | — | — | — | — | — | — |
| ADS-PATH-001 | Attack paths to Tier 0 | — | — | BloodHound:Shortest paths to Domain Admins | — | — | — |
| ADS-PKI-001 | ESC1: enrollee-supplied subject on an authentication template | — | — | — | Locksmith:ESC1 | — | Certipy:ESC1<br>Microsoft Defender for Identity:ESC1 |
| ADS-PKI-002 | ESC2: any-purpose or SubCA template open to low-privileged users | — | — | — | Locksmith:ESC2 | — | Certipy:ESC2 |
| ADS-PKI-003 | ESC3: certificate request agent template open to low-privileged users | — | — | — | Locksmith:ESC3 | — | Certipy:ESC3 |
| ADS-PKI-004 | ESC4: low-privileged write access to certificate templates | — | — | — | Locksmith:ESC4 | — | Certipy:ESC4<br>Microsoft Defender for Identity:ESC4 |
| ADS-PKI-005 | ESC5: dangerous rights on CA enrollment service objects | — | — | — | Locksmith:ESC5 | — | Certipy:ESC5 |
| ADS-PKI-006 | ESC9: authentication template without the security extension | — | — | — | Locksmith:ESC9 | — | Certipy:ESC9 |
| ADS-PKI-007 | ESC15: version 1 template with enrollee-supplied subject | — | — | — | — | — | Certipy:ESC15 |
| ADS-PKI-008 | Certificate templates with small keys | — | — | — | — | — | — |
| ADS-PKI-009 | ESC6: CA accepts subject alternative names from requests | — | — | — | Locksmith:ESC6 | — | Certipy:ESC6 |
| ADS-PKI-010 | ESC7: CA management rights for non-Tier 0 principals | — | — | — | Locksmith:ESC7 | — | Certipy:ESC7 |
| ADS-PKI-011 | ESC11: RPC enrollment without required encryption | — | — | — | — | — | Certipy:ESC11 |
| ADS-PKI-012 | ESC16: security extension disabled CA-wide | — | — | — | — | — | Certipy:ESC16 |
| ADS-PKI-013 | ESC8: web enrollment reachable with NTLM | — | — | — | — | — | Certipy:ESC8 |
| ADS-PKI-014 | ESC13: issuance policy linked to a group | — | — | — | Locksmith:ESC13 | — | Certipy:ESC13 |
| ADS-PRIV-001 | Number of Domain Admins | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-PRIV-002 | Schema Admins and Enterprise Admins membership | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-PRIV-003 | Operator groups are not empty | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-PRIV-004 | Computer accounts in privileged groups | — | — | — | — | — | — |
| ADS-PRIV-005 | Disabled or stale accounts in privileged groups | PingCastle:NEEDS_VERIFICATION | — | — | — | — | — |
| ADS-PRIV-006 | Pre-Windows 2000 Compatible Access is over-populated | PingCastle:A-PreWin2000Other | — | — | — | — | — |
| ADS-PRIV-007 | DnsAdmins has members | — | — | — | — | — | — |
| ADS-PRIV-008 | Recent changes to Tier 0 group membership | — | — | — | — | — | — |
| ADS-PWD-001 | Accounts that share a password | — | — | — | — | — | DSInternals:DuplicatePasswordGroups |
| ADS-PWD-002 | Accounts with an empty password | — | — | — | — | — | — |
| ADS-PWD-003 | Tier 0 account shares its password with a lower-tier account | — | — | — | — | — | — |
| ADS-READY-001 | Clients using unsigned or clear-text LDAP binds | — | — | — | — | — | — |
| ADS-READY-002 | NTLMv1 authentications observed | — | — | — | — | — | — |
| ADS-READY-003 | Kerberos tickets issued with RC4 | — | — | — | — | — | — |
| ADS-TRUST-001 | External trust without SID filtering | PingCastle:T-SIDFiltering | — | — | — | — | — |
| ADS-TRUST-002 | TGT delegation enabled across a trust | PingCastle:T-TGTDelegation | — | — | — | ANSSI:vuln3_trusts_tgt_deleg | — |
| ADS-TRUST-003 | Trust forced to RC4 encryption | — | — | — | — | — | — |
| ADS-TRUST-004 | Cross-organization trust without selective authentication | — | — | — | — | — | — |

## Supplemental reviews — identity (91)

| Rule | Control | PingCastle | Purple Knight | BloodHound | Locksmith | ANSSI | Other |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ADS-REV-101 | Forest functional level | — | — | — | — | — | — |
| ADS-REV-102 | Schema revision approval | — | — | — | — | — | — |
| ADS-REV-103 | Tombstone retention window | — | — | — | — | — | — |
| ADS-REV-104 | Deleted-object recovery window | — | — | — | — | — | — |
| ADS-REV-105 | Protected-group exclusion policy | — | — | — | — | — | — |
| ADS-REV-106 | List-object visibility mode | — | — | — | — | — | — |
| ADS-REV-107 | Anonymous SAM policy | — | — | — | — | — | — |
| ADS-REV-108 | Legacy compatibility group review | — | — | — | — | — | — |
| ADS-REV-109 | Naming-context backup freshness | — | — | — | — | — | — |
| ADS-REV-110 | Replication convergence | — | — | — | — | — | — |
| ADS-REV-111 | Replication isolation duration | — | — | — | — | — | — |
| ADS-REV-112 | Operations master coverage | — | — | — | — | — | — |
| ADS-REV-113 | Branch controller placement | — | — | — | — | — | — |
| ADS-REV-114 | Site subnet assignment | — | — | — | — | — | — |
| ADS-REV-115 | LDAP query policy deviations | — | — | — | — | — | — |
| ADS-REV-116 | Service identifier uniqueness | — | — | — | — | — | — |
| ADS-REV-117 | Sign-in name uniqueness | — | — | — | — | — | — |
| ADS-REV-118 | Legacy account name consistency | — | — | — | — | — | — |
| ADS-REV-119 | Directory conflict resolution | — | — | — | — | — | — |
| ADS-REV-120 | Computer inventory completeness | — | — | — | — | — | — |
| ADS-REV-121 | Lost-and-found object retention | — | — | — | — | — | — |
| ADS-REV-122 | DNS wildcard governance | — | — | — | — | — | — |
| ADS-REV-123 | DNS update policy | — | — | — | — | — | — |
| ADS-REV-124 | DNS record creation policy | — | — | — | — | — | — |
| ADS-REV-125 | Zone transfer approval | — | — | — | — | — | — |
| ADS-REV-126 | DNS administration approval | — | — | — | — | — | — |
| ADS-REV-127 | DNS extension integrity | — | — | — | — | — | — |
| ADS-REV-128 | Privileged membership review coverage | — | — | — | — | — | — |
| ADS-REV-129 | Administrative group nesting exceptions | — | — | — | — | — | — |
| ADS-REV-130 | Cross-organization administrative sponsorship | — | — | — | — | — | — |
| ADS-REV-131 | Administrative rotation compliance | — | — | — | — | — | — |
| ADS-REV-132 | Mailbox separation for administrators | — | — | — | — | — | — |
| ADS-REV-133 | Strong sign-in enforcement | — | — | — | — | — | — |
| ADS-REV-134 | Built-in administrator activation | — | — | — | — | — | — |
| ADS-REV-135 | Built-in administrator use review | — | — | — | — | — | — |
| ADS-REV-136 | Read-only controller key rotation governance | — | — | — | — | — | — |
| ADS-REV-137 | Administrative policy isolation | — | — | — | — | — | — |
| ADS-REV-138 | Authentication silo assignments | — | — | — | — | — | — |
| ADS-REV-139 | Synchronization infrastructure classification | — | — | — | — | — | — |
| ADS-REV-140 | Synchronization permission approval | — | — | — | — | — | — |
| ADS-REV-141 | Managed service identity adoption | — | — | — | — | — | — |
| ADS-REV-142 | Managed service identity custody | — | — | — | — | — | — |
| ADS-REV-143 | Delegated service identity migration approvals | — | — | — | — | — | — |
| ADS-REV-144 | Administrative service identity separation | — | — | — | — | — | — |
| ADS-REV-145 | Service ticket lifetime | — | — | — | — | — | — |
| ADS-REV-146 | User ticket lifetime | — | — | — | — | — | — |
| ADS-REV-147 | Renewal duration | — | — | — | — | — | — |
| ADS-REV-148 | Clock tolerance | — | — | — | — | — | — |
| ADS-REV-149 | Legacy encryption retirement | — | — | — | — | — | — |
| ADS-REV-150 | Kerberos armoring readiness | — | — | — | — | — | — |
| ADS-REV-151 | Authorization data validation | — | — | — | — | — | — |
| ADS-REV-152 | Claims policy consistency | — | — | — | — | — | — |
| ADS-REV-153 | Key registration change authorization | — | — | — | — | — | — |
| ADS-REV-154 | Key registration administration review | — | — | — | — | — | — |
| ADS-REV-155 | Password history minimum | — | — | — | — | — | — |
| ADS-REV-156 | Minimum change interval | — | — | — | — | — | — |
| ADS-REV-157 | Maximum age policy | — | — | — | — | — | — |
| ADS-REV-158 | Lockout duration consistency | — | — | — | — | — | — |
| ADS-REV-159 | Lockout observation window | — | — | — | — | — | — |
| ADS-REV-160 | Resultant password policy assignment | — | — | — | — | — | — |
| ADS-REV-161 | Never-used active accounts | — | — | — | — | — | — |
| ADS-REV-162 | Expired enabled accounts | — | — | — | — | — | — |
| ADS-REV-163 | Inactive managed computers | — | — | — | — | — | — |
| ADS-REV-164 | Human and service identity separation | — | — | — | — | — | — |
| ADS-REV-165 | General expiry exemptions | — | — | — | — | — | — |
| ADS-REV-166 | Legacy and Windows LAPS schema readiness | — | — | — | — | — | — |
| ADS-REV-167 | LAPS rotation deadlines | — | — | — | — | — | — |
| ADS-REV-168 | LAPS encryption coverage | — | — | — | — | — | — |
| ADS-REV-169 | Controller recovery backup coverage | — | — | — | — | — | — |
| ADS-REV-170 | LAPS access recertification | — | — | — | — | — | — |
| ADS-REV-171 | Trust direction approval | — | — | — | — | — | — |
| ADS-REV-172 | Trust type and transitivity | — | — | — | — | — | — |
| ADS-REV-173 | Trust rotation recency | — | — | — | — | — | — |
| ADS-REV-174 | Retired partner relationships | — | — | — | — | — | — |
| ADS-REV-175 | Foreign membership sponsorship | — | — | — | — | — | — |
| ADS-REV-176 | Exchange split-permission governance | — | — | — | — | — | — |
| ADS-REV-177 | Legacy trust retirement | — | — | — | — | — | — |
| ADS-REV-178 | Unsupported member systems | — | — | — | — | — | — |
| ADS-REV-179 | Controller printer publication | — | — | — | — | — | — |
| ADS-REV-180 | Pre-staged device lifecycle | — | — | — | — | — | — |
| ADS-REV-181 | Service publication ownership | — | — | — | — | — | — |
| ADS-REV-182 | Confidential schema governance | — | — | — | — | — | — |
| ADS-REV-183 | Protected descriptor change reconciliation | — | — | — | — | — | — |
| ADS-REV-184 | Ticket service change reconciliation | — | — | — | — | — | — |
| ADS-REV-185 | Domain policy ownership change review | — | — | — | — | — | — |
| ADS-REV-186 | Privileged membership change reconciliation | — | — | — | — | — | — |
| ADS-REV-187 | Controller policy change reconciliation | — | — | — | — | — | — |
| ADS-REV-188 | Migration history change review | — | — | — | — | — | — |
| ADS-REV-189 | Delegation change reconciliation | — | — | — | — | — | — |
| ADS-REV-190 | Controller inventory reconciliation | — | — | — | — | — | — |
| ADS-REV-191 | Controller authentication integrity monitoring | — | — | — | — | — | — |

## Supplemental reviews — pki-access (63)

| Rule | Control | PingCastle | Purple Knight | BloodHound | Locksmith | ANSSI | Other |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ADS-RPKI-001 | ESC1 · Subject identity on authentication certificates | — | — | — | Locksmith2:ESC1 | — | Microsoft Defender for Identity:ESC1 |
| ADS-RPKI-002 | ESC2 · Unrestricted certificate purposes | — | — | — | Locksmith2:ESC2 | — | Microsoft Defender for Identity:ESC2 |
| ADS-RPKI-003 | ESC3 · Enrollment agent scope | — | — | — | Locksmith2:ESC3 | — | Microsoft Defender for Identity:ESC3 |
| ADS-RPKI-004 | ESC4 · Template administration | — | — | — | Locksmith2:ESC4 | — | Microsoft Defender for Identity:ESC4 |
| ADS-RPKI-005 | ESC5 · PKI directory administration | — | — | — | Locksmith2:ESC5 | — | — |
| ADS-RPKI-006 | ESC6 · CA subject alternative name policy | — | — | — | Locksmith2:ESC6 | — | Microsoft Defender for Identity:ESC6 |
| ADS-RPKI-007 | ESC7 · CA operator assignments | — | — | — | Locksmith2:ESC7 | — | Microsoft Defender for Identity:ESC7 |
| ADS-RPKI-008 | ESC8 · Web enrollment transport protection | — | — | — | Locksmith2:ESC8 | — | Microsoft Defender for Identity:ESC8 |
| ADS-RPKI-009 | ESC9 · Template SID extension policy | — | — | — | Locksmith2:ESC9 | — | — |
| ADS-RPKI-010 | ESC10 · Effective certificate mapping policy | — | — | — | Locksmith2:ESC10 | — | — |
| ADS-RPKI-011 | ESC11 · RPC enrollment privacy | — | — | — | Locksmith2:ESC11 | — | Microsoft Defender for Identity:ESC11 |
| ADS-RPKI-012 | ESC12 · YubiHSM2 CA host access | — | — | — | Locksmith2:ESC12 | — | — |
| ADS-RPKI-013 | ESC13 · Issuance policy group links | — | — | — | Locksmith2:ESC13 | — | — |
| ADS-RPKI-014 | ESC14 · Explicit certificate mappings | — | — | — | Locksmith2:ESC14 | — | — |
| ADS-RPKI-015 | ESC15 · Application policy patch assurance | — | — | — | Locksmith2:ESC15 | — | Microsoft Defender for Identity:ESC15 |
| ADS-RPKI-016 | ESC16 · CA-wide SID extension policy | — | — | — | Locksmith2:ESC16 | — | — |
| ADS-RPKI-017 | Issuing authority inventory | — | — | — | — | — | — |
| ADS-RPKI-018 | Template publication reconciliation | — | — | — | — | — | — |
| ADS-RPKI-019 | Enterprise authentication trust | — | — | — | — | — | — |
| ADS-RPKI-020 | Issuer certificate validity | — | — | — | — | — | — |
| ADS-RPKI-021 | Issuer certificate renewal horizon | — | — | — | — | — | — |
| ADS-RPKI-022 | Authority information access publication | — | — | — | — | — | — |
| ADS-RPKI-023 | Revocation publication freshness | — | — | — | — | — | — |
| ADS-RPKI-024 | Certificate template validity | — | — | — | — | — | — |
| ADS-RPKI-025 | RSA issuance key size | — | — | — | — | — | — |
| ADS-RPKI-026 | Certificate signing algorithm | — | — | — | — | — | — |
| ADS-RPKI-027 | Issuance manager approval | — | — | — | — | — | — |
| ADS-RPKI-028 | Authorized issuance signatures | — | — | — | — | — | — |
| ADS-RPKI-029 | Broad enrollment approval | — | — | — | — | — | — |
| ADS-RPKI-030 | Issuance policy OID ownership | — | — | — | — | — | — |
| ADS-RPKI-031 | Retired CA trust review | — | — | — | — | — | — |
| ADS-RACL-001 | Domain root delegation baseline | — | — | — | — | — | — |
| ADS-RACL-002 | AdminSDHolder delegation baseline | — | — | — | — | — | — |
| ADS-RACL-003 | Privileged identity delegation baseline | — | — | — | — | — | — |
| ADS-RACL-004 | Domain controller object delegation baseline | — | — | — | — | — | — |
| ADS-RACL-005 | Domain Controllers OU delegation baseline | — | — | — | — | — | — |
| ADS-RACL-006 | Organizational unit delegation baseline | — | — | — | — | — | — |
| ADS-RACL-007 | Group Policy object delegation baseline | — | — | — | — | — | — |
| ADS-RACL-008 | Configuration partition delegation baseline | — | — | — | — | — | — |
| ADS-RACL-009 | Schema partition delegation baseline | — | — | — | — | — | — |
| ADS-RACL-010 | Certificate services directory delegation baseline | — | — | — | — | — | — |
| ADS-RACL-011 | DNS zone delegation baseline | — | — | — | — | — | — |
| ADS-RACL-012 | Full object control | — | — | — | — | — | — |
| ADS-RACL-013 | General property administration | — | — | — | — | — | — |
| ADS-RACL-014 | Permission administration | — | — | — | — | — | — |
| ADS-RACL-015 | Ownership transfer | — | — | — | — | — | — |
| ADS-RACL-016 | Extended right administration | — | — | — | — | — | — |
| ADS-RACL-017 | Credential reset delegation | — | — | — | — | — | — |
| ADS-RACL-018 | Membership administration | — | — | — | — | — | — |
| ADS-RACL-019 | Service identity registration | — | — | — | — | — | — |
| ADS-RACL-020 | Account control administration | — | — | — | — | — | — |
| ADS-RACL-021 | Logon script assignment | — | — | — | — | — | — |
| ADS-RACL-022 | Group Policy linking | — | — | — | — | — | — |
| ADS-RACL-023 | Delegation policy administration | — | — | — | — | — | — |
| ADS-RACL-024 | Key trust administration | — | — | — | — | — | — |
| ADS-RACL-025 | Local administrator password access | — | — | — | — | — | — |
| ADS-RACL-026 | Managed service credential access | — | — | — | — | — | — |
| ADS-RACL-027 | Child object creation | — | — | — | — | — | — |
| ADS-RACL-028 | Replication permission governance | — | — | — | — | — | — |
| ADS-RACL-029 | Protected object ownership | — | — | — | — | — | — |
| ADS-RACL-030 | Inheritance exceptions | — | — | — | — | — | — |
| ADS-RACL-031 | Broad trustee grants | — | — | — | — | — | — |
| ADS-RACL-032 | Joiner-created computer custody | — | — | — | — | — | — |

## Supplemental reviews — policy (86)

| Rule | Control | PingCastle | Purple Knight | BloodHound | Locksmith | ANSSI | Other |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ADS-MON-001 | Effective audit coverage for Credential Validation | — | — | — | — | — | — |
| ADS-MON-002 | Effective audit coverage for Kerberos Service Ticket Operations | — | — | — | — | — | — |
| ADS-MON-003 | Effective audit coverage for Kerberos Authentication Service | — | — | — | — | — | — |
| ADS-MON-004 | Effective audit coverage for Directory Service Changes | — | — | — | — | — | — |
| ADS-MON-005 | Effective audit coverage for Directory Service Access | — | — | — | — | — | — |
| ADS-MON-006 | Effective audit coverage for Security Group Management | — | — | — | — | — | — |
| ADS-MON-007 | Effective audit coverage for User Account Management | — | — | — | — | — | — |
| ADS-MON-008 | Effective audit coverage for Logon | — | — | — | — | — | — |
| ADS-MON-009 | Effective audit coverage for Special Logon | — | — | — | — | — | — |
| ADS-MON-010 | Effective audit coverage for Process Creation | — | — | — | — | — | — |
| ADS-RGPO-001 | Debug programs assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-002 | Back up files and directories assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-003 | Restore files and directories assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-004 | Take ownership assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-005 | Load and unload device drivers assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-006 | Impersonate a client after authentication assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-007 | Enable delegation assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-008 | Allow local logon assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-009 | Allow Remote Desktop logon assignments on DCs | — | — | — | — | — | — |
| ADS-RGPO-010 | Restricted Groups membership | — | — | — | — | — | — |
| ADS-RGPO-011 | Local administrator assignment by policy | — | — | — | — | — | — |
| ADS-RGPO-012 | LSA protection | — | — | — | — | — | — |
| ADS-RGPO-013 | Credential Guard | — | — | — | — | — | — |
| ADS-RGPO-014 | WDigest credential caching | — | — | — | — | — | — |
| ADS-RGPO-015 | LLMNR policy | — | — | — | — | — | — |
| ADS-RGPO-016 | NetBIOS name resolution | — | — | — | — | — | — |
| ADS-RGPO-017 | Multicast DNS policy | — | — | — | — | — | — |
| ADS-RGPO-018 | WPAD policy | — | — | — | — | — | — |
| ADS-RGPO-019 | PowerShell script block logging | — | — | — | — | — | — |
| ADS-RGPO-020 | PowerShell module logging | — | — | — | — | — | — |
| ADS-RGPO-021 | PowerShell transcription | — | — | — | — | — | — |
| ADS-RGPO-022 | Firewall profile activation | — | — | — | — | — | — |
| ADS-RGPO-023 | Automatic media execution | — | — | — | — | — | — |
| ADS-RGPO-024 | RDP network level authentication | — | — | — | — | — | — |
| ADS-RGPO-025 | Cached interactive logons | — | — | — | — | — | — |
| ADS-RGPO-026 | User Account Control | — | — | — | — | — | — |
| ADS-RGPO-027 | Application control enforcement | — | — | — | — | — | — |
| ADS-DCH-001 | Print Spooler state | — | — | — | — | — | — |
| ADS-DCH-002 | SMB signing requirement | — | — | — | — | — | — |
| ADS-DCH-003 | SMBv1 server support | — | — | — | — | — | — |
| ADS-DCH-004 | LDAP server signing | — | Purple Knight:NEEDS_VERIFICATION | — | — | — | — |
| ADS-DCH-005 | LDAP channel binding | — | — | — | — | — | — |
| ADS-DCH-006 | NTLM audit coverage | — | — | — | — | — | — |
| ADS-DCH-007 | NTLM restrictions | — | — | — | — | — | — |
| ADS-DCH-008 | Remote SAM access restriction | — | — | — | — | — | — |
| ADS-DCH-009 | NTLMv1 acceptance | — | — | — | — | — | — |
| ADS-DCH-010 | LM hash storage policy | — | — | — | — | — | — |
| ADS-DCH-011 | Operating system support window | — | — | — | — | — | — |
| ADS-DCH-012 | DC object placement | — | — | — | — | — | — |
| ADS-DCH-013 | DC object ownership | PingCastle:P-DCOwner | — | — | — | — | — |
| ADS-DCH-014 | DC delegation baseline | — | — | — | — | — | — |
| ADS-DCH-015 | RODC allowed password replication scope | PingCastle:P-RODCRevealOnDemand | — | — | — | — | — |
| ADS-DCH-016 | RODC denied password replication coverage | PingCastle:P-RODCNeverReveal | — | — | — | — | — |
| ADS-DCH-017 | RODC privileged password caching | PingCastle:P-RODCAdminRevealed | — | — | — | — | — |
| ADS-DCH-018 | RODC delegated administration | — | — | — | — | — | — |
| ADS-DCH-019 | Directory Services Restore Mode logon | — | — | — | — | — | — |
| ADS-DCH-020 | Domain controller role inventory | — | — | — | — | — | — |
| ADS-DCH-021 | PDC time configuration | — | — | — | — | — | — |
| ADS-RGPO-028 | Preference password exposure | — | — | — | — | — | — |
| ADS-RGPO-029 | SYSVOL and NETLOGON secret review | — | — | — | — | — | — |
| ADS-RGPO-030 | GPO edit delegation | — | — | — | — | — | — |
| ADS-RGPO-031 | GPO ownership approval | — | — | — | — | — | — |
| ADS-RGPO-032 | SYSVOL policy folder permissions | — | — | — | — | — | — |
| ADS-RGPO-033 | Scope and precedence of linked GPOs | — | — | — | — | — | — |
| ADS-RGPO-034 | Unlinked GPO review | — | — | — | — | — | — |
| ADS-RGPO-035 | Empty GPO review | — | — | — | — | — | — |
| ADS-RGPO-036 | Directory and SYSVOL GPO consistency | — | — | — | — | — | — |
| ADS-RGPO-037 | Privileged task deployment | — | — | — | — | — | — |
| ADS-RGPO-038 | Privileged script deployment | — | — | — | — | — | — |
| ADS-RGPO-039 | Software installation source integrity | — | — | — | — | — | — |
| ADS-RGPO-040 | Logon script source integrity | — | — | — | — | — | — |
| ADS-MON-011 | Command-line process event coverage | — | — | — | — | — | — |
| ADS-MON-012 | Security log retention capacity | — | — | — | — | — | — |
| ADS-MON-013 | Sysmon telemetry availability | — | — | — | — | — | — |
| ADS-MON-014 | LAPS audit visibility | — | — | — | — | — | — |
| ADS-MON-015 | Decoy identity monitoring readiness | — | — | — | — | — | — |
| ADS-MON-016 | Audit coverage of domain root | — | — | — | — | — | — |
| ADS-MON-017 | Audit coverage of AdminSDHolder | — | — | — | — | — | — |
| ADS-MON-018 | Audit coverage of protected GPOs | — | — | — | — | — | — |
| ADS-MON-019 | Audit coverage of certificate templates | — | — | — | — | — | — |
| ADS-DCH-022 | DC maintenance review for Netlogon secure channel updates | — | — | — | — | — | — |
| ADS-DCH-023 | DC maintenance review for print service security updates | — | — | — | — | — | — |
| ADS-DCH-024 | DC maintenance review for authentication relay mitigations | — | — | — | — | — | — |
| ADS-DCH-025 | DC maintenance review for directory account validation updates | — | — | — | — | — | — |
| ADS-DCH-026 | DC maintenance review for certificate identity mapping updates | — | — | — | — | — | — |
| ADS-DCH-027 | DC maintenance review for directory relay hardening | — | — | — | — | — | — |

## Supplemental reviews — recovery (4)

| Rule | Control | PingCastle | Purple Knight | BloodHound | Locksmith | ANSSI | Other |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ADS-REC-001 | Writable DC backup coverage | — | — | — | — | — | — |
| ADS-REC-002 | Recovery credential custody | — | — | — | — | — | — |
| ADS-REC-003 | Forest recovery rehearsal coverage | — | — | — | — | — | — |
| ADS-REC-004 | Recovery-point selection procedure | — | — | — | — | — | — |
