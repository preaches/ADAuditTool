"""Active Directory Certificate Services checks (template and CA object analysis).

Evaluated from directory objects only. CA-local settings (for example the
EDITF_ATTRIBUTESUBJECTALTNAME2 flag, CA permissions such as ManageCA, web enrollment) live
on the CA server and are not read by this version.
"""

from __future__ import annotations

from ..core import Severity
from ..sd import DS_CONTROL_ACCESS, GENERIC_ALL
from ..snapshot import Snapshot
from .acl import dangerous_rights, sid_names, trusted_sids
from .base import check, failed, not_evaluated, passed, warning

CAT = "Active Directory Certificate Services"
ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x1
CT_FLAG_PEND_ALL_REQUESTS = 0x2
CT_FLAG_NO_SECURITY_EXTENSION = 0x80000
AUTH_EKUS = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"}
ANY_PURPOSE = "2.5.29.37.0"
CERT_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
SPECTEROPS = "https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf"
MS_PKI = "https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/"
OWNED = "Review each flagged template with the PKI owner; unpublish it first if it is not needed."


def _pki(s: Snapshot):
    if not s.pki.get("cas"):
        return None
    return s.pki


def published(s: Snapshot) -> set[str]:
    names: set[str] = set()
    for ca in s.pki.get("cas", []):
        names |= set(ca["templates"])
    return names


def low_priv(s: Snapshot) -> set[str]:
    d = s.domain_sid
    return {"S-1-1-0", "S-1-5-11", "S-1-5-32-545"} | ({d + "-513", d + "-515"} if d else set())


def low_priv_enrollers(s: Snapshot, template: dict) -> list[str]:
    sd = template.get("sd")
    if sd is None:
        return []
    out = []
    for ace in sd.aces:
        if not ace.is_allow or not ace.applies_to_object or ace.sid not in low_priv(s):
            continue
        right = ace.mask & DS_CONTROL_ACCESS
        if (ace.object_type in (ENROLL, AUTOENROLL) and right) or (
                ace.object_type is None and (right or ace.mask & GENERIC_ALL)):
            out.append(ace.sid)
    return sorted(set(out))


def _auth_capable(t: dict) -> bool:
    return not t["ekus"] or bool(set(t["ekus"]) & AUTH_EKUS)


def _open(t: dict) -> bool:
    return not t["enroll_flag"] & CT_FLAG_PEND_ALL_REQUESTS and t["ra_sigs"] == 0


def _vulnerable(s: Snapshot, predicate):
    pub, names = published(s), sid_names(s)
    hits = []
    for t in s.pki["templates"]:
        enrollers = low_priv_enrollers(s, t)
        if t["cn"] in pub and enrollers and _open(t) and predicate(t):
            hits.append((t["cn"], "enrollable by " + ", ".join(names.get(x, x) for x in enrollers)))
    return hits


@check("ADS-PKI-001", "ESC1: enrollee-supplied subject on an authentication template", CAT,
       Severity.CRITICAL,
       "A published template where the requester supplies the subject (name flag 0x1), the "
       "EKU allows client authentication (or is empty/any-purpose), no manager approval or "
       "RA signature is required, and a low-privileged group (Domain Users, Domain Computers, "
       "Authenticated Users, Everyone) has an enrollment allow entry. Confirm effective "
       "access and issuance policy separately because deny entries are outside this review.",
       ["Disable 'Supply in the request' or remove the authentication EKU.",
        "Require CA certificate manager approval, or restrict enrollment to a small group.",
        OWNED],
       needs=("pki",), mitre=("T1649",), refs=(SPECTEROPS, MS_PKI),
       sources=("LDAP:msPKI-Certificate-Name-Flag", "LDAP:pKIExtendedKeyUsage", "LDAP:nTSecurityDescriptor"),
       equivalent=("Locksmith:ESC1", "Certipy:ESC1", "Microsoft Defender for Identity:ESC1"),
       detect="Events 4886/4887 where the requester differs from the subject or SAN; CA audit must be enabled.",
       impact="Applications that rely on subject supply (for example web servers, NDES) need a redesigned template.")
def pki001(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    hits = _vulnerable(s, lambda t: t["name_flag"] & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT and _auth_capable(t))
    return failed("%d template(s) match the ESC1 review criteria." % len(hits), hits) if hits else passed("No ESC1 templates.")


@check("ADS-PKI-002", "ESC2: any-purpose or SubCA template open to low-privileged users", CAT,
       Severity.HIGH,
       "A published template with the Any Purpose EKU or no EKU at all (SubCA) that "
       "low-privileged groups can enroll in without approval. The certificate can be used for "
       "any purpose, including as an enrollment agent.",
       ["Restrict the EKU to the required purposes.", OWNED],
       needs=("pki",), mitre=("T1649",), refs=(SPECTEROPS,),
       sources=("LDAP:pKIExtendedKeyUsage", "LDAP:nTSecurityDescriptor"),
       equivalent=("Locksmith:ESC2", "Certipy:ESC2"))
def pki002(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    hits = _vulnerable(s, lambda t: not t["ekus"] or ANY_PURPOSE in t["ekus"])
    return failed("%d template(s) allow ESC2." % len(hits), hits) if hits else passed("No ESC2 templates.")


@check("ADS-PKI-003", "ESC3: certificate request agent template open to low-privileged users", CAT,
       Severity.HIGH,
       "FAIL for a published Certificate Request Agent or Any Purpose template with a broad "
       "enrollment allow entry and no approval or signature requirement. Confirm effective "
       "access and CA enrollment agent restrictions separately.",
       ["Restrict enrollment to a small group and configure enrollment agent restrictions."],
       needs=("pki",), mitre=("T1649",), refs=(SPECTEROPS,),
       sources=("LDAP:pKIExtendedKeyUsage",), equivalent=("Locksmith:ESC3", "Certipy:ESC3"))
def pki003(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    hits = _vulnerable(s, lambda t: CERT_REQUEST_AGENT in t["ekus"] or ANY_PURPOSE in t["ekus"])
    return failed("%d template(s) allow ESC3." % len(hits), hits) if hits else passed("No ESC3 templates.")


@check("ADS-PKI-004", "ESC4: low-privileged write access to certificate templates", CAT,
       Severity.CRITICAL,
       "Template objects where a principal other than SYSTEM, Administrators, Domain Admins "
       "or Enterprise Admins holds GenericAll, GenericWrite, WriteDacl or WriteOwner. The "
       "principal can turn the template into an ESC1 template.",
       ["Remove the ACE and reset the template ACL to the Microsoft default.",
        "Review who changed it (event 5136)."],
       needs=("pki",), mitre=("T1649", "T1222.001"), refs=(SPECTEROPS,),
       sources=("LDAP:nTSecurityDescriptor",),
       equivalent=("Locksmith:ESC4", "Certipy:ESC4", "Microsoft Defender for Identity:ESC4"),
       detect="Event 5136 on pKICertificateTemplate objects.")
def pki004(s: Snapshot):
    if not s.pki.get("templates") and not s.pki.get("cas"):
        return passed("No AD CS templates found.")
    ok, names, hits = trusted_sids(s), sid_names(s), []
    for t in s.pki["templates"]:
        sd = t.get("sd")
        if sd is None:
            continue
        rights: list[str] = []
        owner_bad = bool(sd.owner and sd.owner not in ok)
        for ace in sd.aces:
            if ace.is_allow and ace.applies_to_object and ace.sid not in ok:
                found = set(dangerous_rights(ace)) & {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"}
                if found:
                    rights.append("%s: %s" % (names.get(ace.sid, ace.sid), ", ".join(sorted(found))))
        if owner_bad:
            rights.append("owner: " + names.get(sd.owner, sd.owner))
        hits += [(t["cn"], r) for r in sorted(set(rights))]
    return failed("%d dangerous ACE(s) on templates." % len(hits), hits) if hits \
        else passed("No dangerous template ACLs.")


@check("ADS-PKI-005", "ESC5: dangerous rights on CA enrollment service objects", CAT, Severity.HIGH,
       "CA enrollment-service objects in the Configuration partition where an untrusted "
       "principal holds GenericAll, GenericWrite, WriteDacl or WriteOwner. CA-local "
       "permissions (ManageCA, ManageCertificates; ESC7) are not readable from AD.",
       ["Reset the object ACL to the default and investigate how the ACE was added."],
       needs=("pki",), mitre=("T1649", "T1222.001"), refs=(SPECTEROPS,),
       sources=("LDAP:nTSecurityDescriptor",), equivalent=("Locksmith:ESC5", "Certipy:ESC5"))
def pki005(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    ok, names, hits = trusted_sids(s), sid_names(s), []
    for ca in s.pki["cas"]:
        sd = ca.get("sd")
        if sd is None:
            continue
        for ace in sd.aces:
            found = set(dangerous_rights(ace)) & {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"}
            if ace.is_allow and ace.applies_to_object and ace.sid not in ok and found:
                hits.append((ca["cn"], "%s: %s" % (names.get(ace.sid, ace.sid), ", ".join(sorted(found)))))
    return failed("%d dangerous ACE(s) on CA objects." % len(hits), hits) if hits \
        else passed("CA object ACLs are as expected.")


@check("ADS-PKI-006", "ESC9: authentication template without the security extension", CAT,
       Severity.MEDIUM,
       "A published, low-privileged-enrollable authentication template with the "
       "CT_FLAG_NO_SECURITY_EXTENSION flag (0x80000). Certificates carry no SID, so mapping "
       "depends on weaker rules unless strong certificate binding is enforced on all DCs.",
       ["Clear the flag, and enforce StrongCertificateBindingEnforcement=2 on DCs."],
       needs=("pki",), mitre=("T1649",), refs=(SPECTEROPS,),
       sources=("LDAP:msPKI-Enrollment-Flag",), equivalent=("Locksmith:ESC9", "Certipy:ESC9"))
def pki006(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    hits = _vulnerable(s, lambda t: t["enroll_flag"] & CT_FLAG_NO_SECURITY_EXTENSION and _auth_capable(t))
    return warning("%d template(s) lack the security extension." % len(hits), hits) if hits \
        else passed("No template disables the security extension.")


@check("ADS-PKI-007", "ESC15: version 1 template with enrollee-supplied subject", CAT, Severity.MEDIUM,
       "A published schema-version-1 template with 'Supply in the request' that low-privileged "
       "groups can enroll in (EKUwu, CVE-2024-49019). Whether the CAs are patched cannot be "
       "determined from AD (NEEDS_VERIFICATION).",
       ["Install the November 2024 or later CA updates and move the template to schema version 2 or higher."],
       needs=("pki",), mitre=("T1649",), refs=("https://nvd.nist.gov/vuln/detail/CVE-2024-49019",),
       sources=("LDAP:msPKI-Template-Schema-Version",), equivalent=("Certipy:ESC15",))
def pki007(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    hits = _vulnerable(s, lambda t: t["schema"] == 1 and t["name_flag"] & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
    return warning("%d version 1 template(s) accept supplied subjects." % len(hits), hits) if hits \
        else passed("No version 1 template accepts supplied subjects.")


@check("ADS-PKI-008", "Certificate templates with small keys", CAT, Severity.LOW,
       "Published templates whose configured minimum is between 1 and 2047 bits. "
       "The snapshot lacks the key algorithm. Confirm RSA before applying this threshold.",
       ["Raise the minimum key size to 2048 (RSA) or use ECDSA P-256 or higher."],
       fp="Elliptic curve keys use smaller bit lengths. Review the algorithm before treating a match as weak.",
       needs=("pki",), refs=(MS_PKI,), sources=("LDAP:msPKI-Minimal-Key-Size",),
       impact="Very old devices that cannot generate 2048-bit keys will fail to enroll.")
def pki008(s: Snapshot):
    if _pki(s) is None:
        return passed("No enterprise CA found in Active Directory.")
    pub = published(s)
    hits = [(t["cn"], "minimum key size %d" % t["key_size"]) for t in s.pki["templates"]
            if t["cn"] in pub and 0 < t["key_size"] < 2048]
    return warning("%d template(s) need key algorithm review." % len(hits), hits) if hits \
        else passed("No reported key minimum was between 1 and 2047 bits.")
