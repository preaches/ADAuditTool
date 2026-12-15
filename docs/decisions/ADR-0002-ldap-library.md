# ADR-0002 — ldap library

Status • Draft for implementation qualification

Select the Windows LDAP client (Wldap32) behind the Python search transport. This reuses the platform credential context and its signing and sealing options. ldap3 would require qualification of a separate Windows authentication integration. ADSI exposes a broader object-management interface than this collector needs. A narrow native binding brings explicit buffer ownership, cancellation and Unicode conversion obligations. Gate 3 must validate those in Windows integration tests. [Microsoft LDAP API](https://learn.microsoft.com/en-us/windows/win32/api/_ldap/)
