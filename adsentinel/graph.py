"""Attack-path graph to Tier 0 and its minimum cut (the smallest set of fixes that removes
every path found).

Nodes are principals (by display name), hosts (``host:<fqdn>``) and the single target
``Tier 0``. Edges come from facts already in the snapshot: dangerous ACEs on Tier 0
objects, DCSync, GPO edit rights where Tier 0 lives, vulnerable certificate templates,
gMSA readers, DnsAdmins, roastable Tier 0 accounts, local admin rights and Tier 0 sessions
or services on hosts, and shared passwords. Group nesting beyond what LDAP returned is not
expanded, so the graph under-approximates; every edge it shows is real.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .snapshot import TIER0_GROUPS, UAC_DONT_REQ_PREAUTH, UAC_TRUSTED_FOR_DELEGATION, Snapshot

TARGET = "Tier 0"
BROAD_NAMES = {"Everyone", "Authenticated Users", "Domain Users", "Domain Computers", "Users",
               "Anonymous Logon", "Pre-Windows 2000 Compatible Access"}


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    label: str


def build(s: Snapshot) -> list[Edge]:
    from .checks.acl import dangerous_rights, sid_names, trusted_sids
    from .checks.attack import (
        DMSA_CLASS, _tier0_linked_gpos, broad_sids, live_allows, takeover_rights, tier0_sids,
    )
    from .checks.pki import (
        ANY_PURPOSE, CERT_REQUEST_AGENT, CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT, _auth_capable, _open,
        low_priv_enrollers, published,
    )
    from .sd import (
        DS_CONTROL_ACCESS, DS_CREATE_CHILD, DS_REPLICATION_GET_CHANGES_ALL, GENERIC_ALL, WRITE_DAC,
        WRITE_OWNER,
    )

    names = sid_names(s)
    names.update(broad_sids(s))
    ok = tier0_sids(s)
    edges: set[Edge] = set()

    def name(sid: str) -> str:
        return names.get(sid, sid)

    def to_t0(sid: str, label: str) -> None:
        if sid not in ok:
            edges.update({Edge(name(sid), TARGET, label)})

    # ACLs on the domain root, AdminSDHolder, DC OU and Tier 0 groups (+ DCSync)
    trusted = trusted_sids(s)
    for label, sd in s.sds.items():
        for ace in live_allows(sd):
            if ace.sid in trusted:
                continue
            rights = dangerous_rights(ace)
            if label == "Domain root" and ace.mask & (DS_CONTROL_ACCESS | GENERIC_ALL) and \
                    ace.object_type in (None, DS_REPLICATION_GET_CHANGES_ALL):
                rights = rights + ["DCSync"]
            if rights:
                to_t0(ace.sid, "%s on %s" % ("/".join(rights), label))
        if sd.owner and sd.owner not in trusted:
            to_t0(sd.owner, "owns %s" % label)
    # Tier 0 accounts and DC objects
    for dn, item in s.object_sds.items():
        what = dn.split(",", 1)[0].split("=", 1)[-1]
        for ace in live_allows(item["sd"]):
            rights = takeover_rights(ace)
            if rights:
                to_t0(ace.sid, "%s on %s" % (rights[0], what))
    # GPOs linked where Tier 0 lives
    sensitive = _tier0_linked_gpos(s)
    for gpo in s.gpos:
        if gpo["guid"] not in sensitive or gpo.get("sd") is None:
            continue
        for ace in live_allows(gpo["sd"]):
            if [r for r in dangerous_rights(ace) if r != "AllExtendedRights"]:
                to_t0(ace.sid, "edits GPO %s" % (gpo["name"] or gpo["guid"]))
    # AD CS
    if s.pki.get("cas"):
        pub = published(s)
        for t in s.pki.get("templates", []):
            if t["cn"] not in pub or not _open(t):
                continue
            esc = ("ESC1" if t["name_flag"] & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT and _auth_capable(t)
                   else "ESC2" if not t["ekus"] or ANY_PURPOSE in t["ekus"]
                   else "ESC3" if CERT_REQUEST_AGENT in t["ekus"] else "")
            if esc:
                for sid in low_priv_enrollers(s, t):
                    to_t0(sid, "%s via template %s" % (esc, t["cn"]))
    # gMSA readers of Tier 0 gMSAs
    t0_dns = {m["dn"] for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])}
    for g in s.gmsas:
        if g["dn"] in t0_dns:
            for ace in live_allows(g.get("readers")):
                to_t0(ace.sid, "reads gMSA password of %s" % g["sam"])
    # DnsAdmins
    dns = s.extra_groups.get("DnsAdmins", {})
    for member in dns.get("members", []):
        edges.update({Edge(member.split(",", 1)[0].split("=", 1)[-1], TARGET, "DnsAdmins (DLL load on DC)")})
    # BadSuccessor (only with a 2025 DC)
    if any("2025" in (c.get("os") or "") for c in s.dc_computers()):
        for ou in s.ous:
            for ace in live_allows(ou.get("sd")):
                create = ace.mask & DS_CREATE_CHILD and ace.object_type in (None, DMSA_CLASS)
                if create or ace.mask & (GENERIC_ALL | WRITE_DAC | WRITE_OWNER):
                    to_t0(ace.sid, "creates dMSA in %s (BadSuccessor)" % ou["dn"].split(",", 1)[0])
    # roastable Tier 0 accounts: any domain user can request the ticket
    for n in TIER0_GROUPS:
        for m in s.groups.get(n, {}).get("members", []):
            if m.get("is_computer") or not m.get("enabled", True):
                continue
            if m.get("spn") and not m["sam"].lower().startswith("krbtgt"):
                edges.update({Edge("Domain Users", TARGET, "Kerberoast %s (offline crack)" % m["sam"])})
            if m.get("uac", 0) & UAC_DONT_REQ_PREAUTH:
                edges.update({Edge("Domain Users", TARGET, "AS-REP roast %s (offline crack)" % m["sam"])})
    # unconstrained delegation outside the DCs: coerce a DC, capture its TGT
    for c in s.computers:
        if c.get("enabled") and c["uac"] & UAC_TRUSTED_FOR_DELEGATION and not c.get("is_dc"):
            edges.update({Edge("host:" + (c.get("dns") or c["sam"]), TARGET,
                               "unconstrained delegation (coerce DC, capture TGT)")})
    # hosts: who is admin where, and what Tier 0 material sits there
    t0_sams = {m["sam"].lower() for n in TIER0_GROUPS for m in s.groups.get(n, {}).get("members", [])}
    for h in s.hosts:
        node = "host:" + h["dns"]
        for m in h.get("local_admins") or []:
            sid = m.get("sid", "")
            if s.domain_sid and sid.startswith(s.domain_sid + "-") or sid in broad_sids(s):
                if sid not in ok:
                    edges.update({Edge(name(sid) if sid in names else (m.get("name") or sid), node, "local admin")})
        for x in h.get("sessions") or []:
            if x["user"].lower() in t0_sams and not h.get("is_dc"):
                edges.update({Edge(node, TARGET, "Tier 0 session %s\\%s" % (x["domain"], x["user"]))})
        for svc in h.get("services") or []:
            acct = svc["account"].split("\\")[-1].split("@")[0].lower()
            if acct in t0_sams and not h.get("is_dc"):
                edges.update({Edge(node, TARGET, "service %s runs as Tier 0 %s" % (svc["service"], svc["account"]))})
    # shared passwords between a lower-tier and a Tier 0 account
    for g in s.passwords.get("groups", []):
        priv = [m for m in g["members"] if m.lower() in t0_sams]
        if priv:
            for m in g["members"]:
                if m.lower() not in t0_sams:
                    edges.update({Edge(m, TARGET, "same password as %s" % priv[0])})
    return sorted(edges, key=lambda e: (e.src, e.dst, e.label))


def shortest_paths(edges: list[Edge], target: str = TARGET) -> dict[str, list[Edge]]:
    """For every node that can reach the target, one shortest path (list of edges)."""
    incoming: dict[str, list[Edge]] = {}
    for e in edges:
        incoming.setdefault(e.dst, []).append(e)
    nxt: dict[str, Edge] = {}
    queue, seen = deque([target]), {target}
    while queue:
        node = queue.popleft()
        for e in incoming.get(node, []):
            if e.src not in seen:
                seen |= {e.src}
                nxt[e.src] = e
                queue.append(e.src)
    out = {}
    for start in nxt:
        path, node = [], start
        while node != target:
            path.append(nxt[node])
            node = nxt[node].dst
        out[start] = path
    return out


def min_cut(edges: list[Edge], sources: set[str], target: str = TARGET) -> list[Edge]:
    """Minimum set of edges (unit capacity) whose removal disconnects all sources from the
    target. Edmonds-Karp max-flow; the graph is small (hundreds of edges)."""
    src = "\0source"
    cap: dict[tuple[str, str], int] = {}
    labels: dict[tuple[str, str], list[Edge]] = {}
    adj: dict[str, set[str]] = {}
    inf = 10 ** 9

    def link(a: str, b: str, c: int) -> None:
        cap[(a, b)] = cap.get((a, b), 0) + c
        cap.setdefault((b, a), 0)
        adj.setdefault(a, set()).update({b})
        adj.setdefault(b, set()).update({a})

    for e in edges:
        link(e.src, e.dst, 1)
        labels.setdefault((e.src, e.dst), []).append(e)
    for s_node in sources:
        link(src, s_node, inf)
    while True:
        parent: dict[str, str] = {src: src}
        queue = deque([src])
        while queue and target not in parent:
            u = queue.popleft()
            for v in adj.get(u, ()):
                if v not in parent and cap[(u, v)] > 0:
                    parent[v] = u
                    queue.append(v)
        if target not in parent:
            break
        flow, v = inf, target
        while v != src:
            flow = min(flow, cap[(parent[v], v)])
            v = parent[v]
        v = target
        while v != src:
            cap[(parent[v], v)] -= flow
            cap[(v, parent[v])] += flow
            v = parent[v]
    reach, queue = {src}, deque([src])
    while queue:
        u = queue.popleft()
        for v in adj.get(u, ()):
            if v not in reach and cap[(u, v)] > 0:
                reach |= {v}
                queue.append(v)
    cut = []
    for (a, b), items in labels.items():
        if a in reach and b not in reach:
            cut.extend(items)
    return sorted(cut, key=lambda e: (e.src, e.label))


def analyse(s: Snapshot) -> dict:
    edges = build(s)
    paths = shortest_paths(edges)
    principals = {n for n in paths if not n.startswith("host:")}
    cut = min_cut(edges, principals) if principals else []
    return {"edges": edges, "paths": paths, "cut": cut,
            "broad": sorted(n for n in paths if n in BROAD_NAMES)}
