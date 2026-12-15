"""Attack paths to Tier 0 with the minimum set of fixes (graph min-cut)."""

from __future__ import annotations

from ..core import Severity
from ..graph import TARGET, analyse
from ..snapshot import Snapshot
from .base import check, failed, passed, warning

CAT = "Attack paths"


def render(path) -> str:
    return " -> ".join([path[0].src] + ["[%s] %s" % (e.label, e.dst) for e in path])


@check("ADS-PATH-001", "Attack paths to Tier 0", CAT, Severity.CRITICAL,
       "Builds a graph from every collected fact that hands over Tier 0 (dangerous ACEs, "
       "DCSync, GPO edit rights, vulnerable templates, gMSA readers, DnsAdmins, roastable "
       "Tier 0 accounts, unconstrained delegation, local admin rights with Tier 0 sessions or "
       "services, shared passwords) and finds who can reach Tier 0. FAIL when a broad group "
       "(Domain Users, Authenticated Users, Everyone, ...) has a path: every user is "
       "effectively Domain Admin. WARNING when only specific principals have one. The "
       "'choke points' are a minimum cut: fixing just those edges removes every path found.",
       ["Fix the listed choke points first; they cover every path with the fewest changes.",
        "Then re-run the scan and confirm the path count is zero."],
       needs=("security descriptors",), mitre=("TA0004", "TA0008"),
       refs=("https://bloodhound.specterops.io/resources/edges/overview",),
       sources=("All collected datasets",), equivalent=("BloodHound:Shortest paths to Domain Admins",),
       fp="Kerberoast/AS-REP edges assume the password can be cracked.")
def path001(s: Snapshot):
    result = analyse(s)
    paths, cut = result["paths"], result["cut"]
    principals = {n: p for n, p in paths.items() if not n.startswith("host:")}
    if not principals:
        return passed("No path to Tier 0 found in the collected data.")
    rows = [("Choke point", "%s -[%s]-> %s" % (e.src, e.label, e.dst)) for e in cut]
    ordered = sorted(principals.items(), key=lambda kv: (kv[0] not in result["broad"], len(kv[1]), kv[0]))
    rows += [(start, render(path)) for start, path in ordered]
    text = "%d principal(s) can reach %s; %d fix(es) remove every path." % (len(principals), TARGET, len(cut))
    if result["broad"]:
        return failed("Any domain user can reach Tier 0 (%s). " % ", ".join(result["broad"]) + text, rows)
    return warning(text, rows)
