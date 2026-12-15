"""AD CS checks that need the CA's own configuration (read over remote registry from the DC)
or a probe of its web enrollment endpoint, plus ESC13 (issuance policy linked to a group)."""

from __future__ import annotations

from ..core import Severity
from ..sd import parse_security_descriptor
from ..snapshot import Snapshot
from .acl import sid_names
from .attack import tier0_sids
from .base import check, failed, not_evaluated, passed, warning
from .pki import SPECTEROPS, _open, low_priv_enrollers, published

CAT = "Active Directory Certificate Services"
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
IF_ENFORCEENCRYPTICERTREQUEST = 0x00000200
CA_ACCESS_ADMIN, CA_ACCESS_OFFICER = 0x1, 0x2
SID_SECURITY_EXTENSION = "1.3.6.1.4.1.311.25.2"
LOCKSMITH = "https://github.com/jakehildreth/Locksmith"
NEEDS_CA = ("ca config",)


def _cas(s: Snapshot):
    return [c for c in s.ca_config if c]


@check("ADS-PKI-009", "ESC6: CA accepts subject alternative names from requests", CAT, Severity.HIGH,
       "EDITF_ATTRIBUTESUBJECTALTNAME2 is set in the CA policy module EditFlags, so any "
       "template a user can enroll in lets them name another identity in the SAN.",
       ["certutil -config <CA> -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2; "
        "restart CertSvc."],
       needs=NEEDS_CA, mitre=("T1649",), refs=(SPECTEROPS, LOCKSMITH),
       sources=("Remote registry: CertSvc\\Configuration\\<CA>\\PolicyModules\\...\\EditFlags",),
       equivalent=("Certipy:ESC6", "Locksmith:ESC6"),
       impact="Requests that rely on the SAN attribute (some appliances) must use a template "
              "with 'Supply in the request' instead.")
def pki009(s: Snapshot):
    cas = _cas(s)
    if not cas:
        return not_evaluated("No CA configuration was readable.")
    hits = [(c["ca"], c["host"]) for c in cas if (c.get("edit_flags") or 0) & EDITF_ATTRIBUTESUBJECTALTNAME2]
    return failed("%d CA(s) accept requester SANs." % len(hits), hits) if hits else passed("Flag not set.")


@check("ADS-PKI-010", "ESC7: CA management rights for non-Tier 0 principals", CAT, Severity.CRITICAL,
       "ManageCA or ManageCertificates on the CA (its Security registry value) granted to a "
       "principal outside Tier 0. ManageCA can enable ESC6 or approve pending requests; "
       "ManageCertificates can issue failed requests.",
       ["Remove the rights in the CA console (Security tab) for everyone but PKI Tier 0 admins."],
       needs=NEEDS_CA, mitre=("T1649",), refs=(SPECTEROPS, LOCKSMITH),
       sources=("Remote registry: CertSvc\\Configuration\\<CA>\\Security",),
       equivalent=("Certipy:ESC7", "Locksmith:ESC7"))
def pki010(s: Snapshot):
    cas = [c for c in _cas(s) if c.get("security")]
    if not cas:
        return not_evaluated("No CA security descriptor was readable.")
    ok, names, hits = tier0_sids(s), sid_names(s), []
    for c in cas:
        sd = parse_security_descriptor(bytes.fromhex(c["security"]))
        for ace in sd.aces:
            if not ace.is_allow or ace.sid in ok:
                continue
            rights = [n for bit, n in ((CA_ACCESS_ADMIN, "ManageCA"), (CA_ACCESS_OFFICER, "ManageCertificates"))
                      if ace.mask & bit]
            if rights:
                hits.append((names.get(ace.sid, ace.sid), "%s: %s" % (c["ca"], ", ".join(rights))))
    return failed("%d dangerous CA right(s)." % len(hits), hits) if hits else passed("Only Tier 0 manages the CA.")


@check("ADS-PKI-011", "ESC11: RPC enrollment without required encryption", CAT, Severity.HIGH,
       "IF_ENFORCEENCRYPTICERTREQUEST is not set in InterfaceFlags, so NTLM authentication to "
       "the CA's RPC interface can be relayed to obtain a certificate.",
       ["certutil -setreg CA\\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST; restart CertSvc."],
       needs=NEEDS_CA, mitre=("T1557", "T1649"),
       refs=("https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/",),
       sources=("Remote registry: CertSvc\\Configuration\\<CA>\\InterfaceFlags",),
       equivalent=("Certipy:ESC11",), impact="Windows XP / Server 2003 clients cannot enroll.")
def pki011(s: Snapshot):
    cas = [c for c in _cas(s) if c.get("interface_flags") is not None]
    if not cas:
        return not_evaluated("InterfaceFlags was not readable.")
    hits = [(c["ca"], c["host"]) for c in cas if not c["interface_flags"] & IF_ENFORCEENCRYPTICERTREQUEST]
    return failed("%d CA(s) do not enforce RPC encryption." % len(hits), hits) if hits else passed("Enforced.")


@check("ADS-PKI-012", "ESC16: security extension disabled CA-wide", CAT, Severity.CRITICAL,
       "The SID security extension (1.3.6.1.4.1.311.25.2) is in the policy module's "
       "DisableExtensionList, so no certificate carries the requester's SID and strong "
       "certificate mapping cannot work (every template behaves like ESC9).",
       ["Remove the OID from DisableExtensionList and restart CertSvc."],
       needs=NEEDS_CA, mitre=("T1649",), refs=(LOCKSMITH,),
       sources=("Remote registry: ...\\PolicyModules\\...\\DisableExtensionList",),
       equivalent=("Certipy:ESC16",))
def pki012(s: Snapshot):
    cas = _cas(s)
    if not cas:
        return not_evaluated("No CA configuration was readable.")
    hits = [(c["ca"], c["host"]) for c in cas if SID_SECURITY_EXTENSION in (c.get("disabled_extensions") or [])]
    return failed("%d CA(s) disable the SID extension." % len(hits), hits) if hits else passed("Extension enabled.")


@check("ADS-PKI-013", "ESC8: web enrollment reachable with NTLM", CAT, Severity.CRITICAL,
       "http://<CA>/certsrv/ answers with an NTLM or Negotiate challenge, so coerced machine "
       "authentication (for example a DC's) can be relayed to obtain a certificate for that "
       "machine. HTTPS-only endpoints are WARNING: Extended Protection for Authentication "
       "cannot be observed from outside, verify it in IIS.",
       ["Remove the Web Enrollment role if unused; otherwise require HTTPS with EPA and "
        "disable NTLM on the IIS site."],
       needs=("web enrollment",), mitre=("T1557", "T1649"),
       refs=("https://support.microsoft.com/kb/5005413", SPECTEROPS),
       sources=("Probe: GET /certsrv/ on CA hosts",), equivalent=("Certipy:ESC8",))
def pki013(s: Snapshot):
    if not s.pki.get("cas"):
        return passed("No enterprise CA.")
    if not s.web_enrollment:
        return passed("No CA answered on /certsrv/.")
    http = [(w["host"], "HTTP %d with NTLM/Negotiate" % w["status"]) for w in s.web_enrollment
            if w["scheme"] == "http" and w["ntlm"]]
    https = [(w["host"], "HTTPS %d with NTLM/Negotiate - verify EPA" % w["status"]) for w in s.web_enrollment
             if w["scheme"] == "https" and w["ntlm"]]
    if http:
        return failed("Web enrollment accepts NTLM over HTTP on %d host(s)." % len(http), http + https)
    if https:
        return warning("Web enrollment over HTTPS; EPA must be confirmed.", https)
    return passed("No NTLM-enabled web enrollment found.")


@check("ADS-PKI-014", "ESC13: issuance policy linked to a group", CAT, Severity.HIGH,
       "A published template that low-privileged users can enroll in carries an issuance "
       "policy whose OID object is linked to a group (msDS-OIDToGroupLink). Authenticating "
       "with such a certificate adds that group to the user's token.",
       ["Remove the group link, or restrict enrollment on the template to the intended members."],
       needs=("pki", "pki oids"), mitre=("T1649",),
       refs=("https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53",),
       sources=("LDAP:msPKI-Certificate-Policy", "LDAP:msDS-OIDToGroupLink"),
       equivalent=("Certipy:ESC13", "Locksmith:ESC13"))
def pki014(s: Snapshot):
    if not s.pki.get("cas"):
        return passed("No enterprise CA.")
    links = {o["oid"]: o for o in s.oid_links if o.get("oid")}
    if not links:
        return passed("No issuance policy is linked to a group.")
    pub, names, hits = published(s), sid_names(s), []
    for t in s.pki.get("templates", []):
        enrollers = low_priv_enrollers(s, t)
        for oid in t.get("policies", []):
            if oid in links and t["cn"] in pub and enrollers and _open(t):
                hits.append((t["cn"], "policy %s -> %s; enrollable by %s" % (
                    links[oid]["name"] or oid, links[oid]["group"],
                    ", ".join(names.get(x, x) for x in enrollers))))
    return failed("%d template(s) grant group membership via issuance policy." % len(hits), hits) \
        if hits else warning("Issuance policies are linked to groups; no low-privileged template uses them.",
                             [(o["name"] or o["oid"], o["group"]) for o in links.values()])
