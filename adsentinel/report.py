"""Self-contained HTML and JSON reports.

The HTML file has no external assets and is fully readable without scripts (findings are
<details> elements). A small inline script only adds search and filter buttons.
"""

from __future__ import annotations

import json
import math
import time
from html import escape
from typing import Any

from .core import Status
from .engine import ScanResult

VERSION = "1.1.0"
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
STATUS_ORDER = {Status.FAIL: 0, Status.WARNING: 1, Status.ERROR: 2, Status.NOT_EVALUATED: 3,
                Status.PASS: 4}
SEV_COLORS = {"Critical": "#b42318", "High": "#e0590b", "Medium": "#c99400", "Low": "#2f6fdb",
              "Info": "#667085"}
MAX_ROWS = 250


def _fmt(value: float | None) -> str:
    return "n/a" if value is None else "%.0f" % value


def host_rows(result: ScanResult) -> list[dict[str, Any]]:
    """Compact per-host summary shared by the HTML report, report.json and the window."""
    from .checks.attack import broad_sids
    from .checks.hosts import tier0_accounts
    broad = broad_sids(result.snapshot)
    tier0 = tier0_accounts(result.snapshot)
    rows = []
    for h in result.snapshot.hosts:
        reg = h.get("registry") or {}
        admins = h.get("local_admins")
        issues = []
        smb = h.get("smb") or {}
        if smb.get("signing_required") is False:
            issues.append("SMB signing not required")
        if smb.get("smb1"):
            issues.append("SMBv1")
        if admins and any(m.get("sid") in broad for m in admins):
            issues.append("Broad local admin")
        sessions = [x for x in (h.get("sessions") or []) if x["user"].lower() in tier0]
        if sessions and not h.get("is_dc"):
            issues.append("Tier 0 session")
        if (h.get("pipes") or {}).get("spoolss") and h.get("role") != "Workstation":
            issues.append("Spooler")
        if (h.get("pipes") or {}).get("webclient"):
            issues.append("WebClient")
        if reg.get(r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest|UseLogonCredential") == 1:
            issues.append("WDigest")
        if any(e["severity"] in ("Critical", "High") for s in (h.get("shares") or []) for e in s.get("exposure", [])):
            issues.append("Open share")
        rows.append({
            "host": h.get("dns", ""), "role": h.get("role", ""), "os": h.get("os", ""),
            "reachable": bool(h.get("reachable")),
            "signing": smb.get("signing_required") if h.get("reachable") else None,
            "smb1": smb.get("smb1") if h.get("reachable") else None,
            "admins": None if admins is None or not h.get("reachable") else len(admins),
            "registry": h.get("registry") is not None, "issues": issues,
            "errors": "; ".join("%s: %s" % kv for kv in (h.get("errors") or {}).items()),
        })
    return rows


def to_json(result: ScanResult) -> str:
    rows = []
    for f in result.findings:
        meta = result.metadata[f.check_id]
        rows.append({
            "id": f.check_id, "title": meta.title, "category": meta.category,
            "severity": meta.severity.value, "status": f.status.value,
            "explanation": f.explanation, "mitre": list(meta.mitre_attack),
            "affected": [{"id": a.identifier, "location": a.location} for a in f.affected_objects],
            "remediation": list(meta.remediation_steps),
        })
    done, total = result.coverage
    snap = result.snapshot
    return json.dumps({
        "tool": "ADSentinel", "version": VERSION,
        "generated": time.strftime("%Y-%m-%d %H:%M", time.localtime(snap.collected_at or time.time())),
        "domain": snap.domain.get("dn", ""), "server": snap.server, "score": result.global_score,
        "category_scores": result.category_scores, "maturity": result.maturity,
        "coverage": {"evaluated": done, "total": total}, "counts": result.counts,
        "unavailable": snap.unavailable, "skipped": snap.skipped, "host_scan": snap.host_scan,
        "hosts": host_rows(result), "findings": rows,
    }, indent=2)


CSS = """
:root{--ink:#101828;--muted:#667085;--line:#e4e7ec;--bg:#f4f6fa;--card:#fff;--navy:#0b1730;
--accent:#2f6fdb;--fail:#b42318;--warn:#c47a00;--pass:#15803d;--na:#98a2b3}
*{box-sizing:border-box}html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,-apple-system,Arial,sans-serif}
header{background:linear-gradient(120deg,#0b1730 0%,#14294f 60%,#1d3a6e 100%);color:#fff;padding:28px 40px 70px}
.brand{display:flex;align-items:center;gap:12px;font-weight:600;letter-spacing:.3px;opacity:.9}
.logo{width:30px;height:30px;border-radius:8px;background:#2f6fdb;display:grid;place-items:center;font-weight:700}
h1{margin:14px 0 6px;font-size:28px;font-weight:600}
.meta{display:flex;flex-wrap:wrap;gap:8px 28px;color:#c9d4ea;font-size:13px}.meta b{color:#fff;font-weight:600}
main{max-width:1240px;margin:-48px auto 40px;padding:0 24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;box-shadow:0 1px 2px #1018280d}
.kpi small{color:var(--muted);text-transform:uppercase;letter-spacing:.6px;font-size:11px;font-weight:600}
.kpi .v{font-size:30px;font-weight:650;margin-top:4px}.kpi .s{color:var(--muted);font-size:12px}
.gauge{display:flex;align-items:center;gap:16px}
section{margin-top:28px}h2{font-size:18px;margin:0 0 12px;font-weight:600}
.sub{color:var(--muted);margin:-8px 0 14px;font-size:13px}
table{border-collapse:collapse;width:100%;font-size:13px}
th{color:var(--muted);font-weight:600;text-align:left;font-size:11.5px;text-transform:uppercase;letter-spacing:.5px}
td,th{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
td.wrap{word-break:break-word}tr:last-child td{border-bottom:0}
.bar{height:8px;border-radius:5px;background:#eef1f6;overflow:hidden;min-width:120px}
.bar i{display:block;height:100%}
.chip{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11.5px;font-weight:600;white-space:nowrap}
.FAIL{background:#fee4e2;color:var(--fail)}.WARNING{background:#fef0c7;color:#93370d}
.PASS{background:#dcfae6;color:var(--pass)}.NOT_EVALUATED,.ERROR{background:#f2f4f7;color:#475467}
.sev{font-weight:600}.Critical{color:#b42318}.High{color:#e0590b}.Medium{color:#a57900}.Low{color:#2f6fdb}.Info{color:#667085}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
details.f{background:var(--card);border:1px solid var(--line);border-radius:12px;margin:10px 0;overflow:hidden}
details.f summary{list-style:none;cursor:pointer;padding:13px 16px;display:grid;grid-template-columns:110px 92px 1fr auto;gap:12px;align-items:center}
details.f summary::-webkit-details-marker{display:none}
details.f[open] summary{border-bottom:1px solid var(--line);background:#fafbfd}
.fid{font-family:Consolas,monospace;color:var(--muted);font-size:12.5px}.ft{font-weight:600}
.fb{padding:14px 18px 18px}.fb h4{margin:16px 0 6px;font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted)}
.fb p{margin:6px 0}.fb ol{margin:6px 0 0 18px;padding:0}
.lead{font-size:14.5px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.toolbar input{flex:1;min-width:220px;padding:9px 12px;border:1px solid var(--line);border-radius:10px;font:inherit}
.toolbar button{border:1px solid var(--line);background:#fff;padding:7px 12px;border-radius:999px;cursor:pointer;font:inherit;font-size:12.5px}
.toolbar button.on{background:var(--navy);color:#fff;border-color:var(--navy)}
.ok{color:var(--pass);font-weight:600}.bad{color:var(--fail);font-weight:600}.na{color:var(--na)}
.tag{display:inline-block;background:#fee4e2;color:#912018;border-radius:6px;padding:0 7px;margin:1px 4px 1px 0;font-size:11.5px}
.path{font-family:Consolas,monospace;font-size:12.5px}
.cut{background:#fff6ed;border:1px solid #fddcab;border-radius:10px;padding:10px 14px;margin-bottom:10px}
footer{color:var(--muted);text-align:center;font-size:12px;margin:30px 0}
@media print{header{padding:20px}main{margin-top:10px}.toolbar{display:none}details.f{break-inside:avoid}}
"""

SCRIPT = """
(function(){var q=document.getElementById('q'),bs=document.querySelectorAll('[data-f]'),cur='problems';
function apply(){var t=q.value.toLowerCase();document.querySelectorAll('details.f').forEach(function(d){
var s=d.dataset.status,ok=cur=='all'||(cur=='problems'&&(s=='FAIL'||s=='WARNING'))||(cur=='fail'&&s=='FAIL')
||(cur=='pass'&&s=='PASS')||(cur=='ne'&&(s=='NOT_EVALUATED'||s=='ERROR'));
d.style.display=ok&&(!t||d.textContent.toLowerCase().indexOf(t)>=0)?'':'none';});}
bs.forEach(function(b){b.onclick=function(){bs.forEach(function(x){x.classList.remove('on')});b.classList.add('on');cur=b.dataset.f;apply();};});
q.oninput=apply;apply();})();
"""


def _logo() -> str:
    from .assets import LOGO_64
    return LOGO_64


def _gauge(score: float | None) -> str:
    value = 0 if score is None else max(0.0, min(100.0, score))
    color = "#15803d" if value < 25 else "#c99400" if value < 50 else "#e0590b" if value < 75 else "#b42318"
    r, c = 34, 2 * math.pi * 34
    return ("<svg width=86 height=86 viewBox='0 0 86 86'><circle cx=43 cy=43 r=%d fill=none stroke='#eef1f6' "
            "stroke-width=9 /><circle cx=43 cy=43 r=%d fill=none stroke='%s' stroke-width=9 stroke-linecap=round "
            "stroke-dasharray='%.1f %.1f' transform='rotate(-90 43 43)'/><text x=43 y=49 text-anchor=middle "
            "font-size=20 font-weight=700 fill='#101828'>%s</text></svg>" % (
                r, r, color, c * value / 100, c, _fmt(score)))


def _severity_bar(result: ScanResult) -> str:
    counts = {k: 0 for k in ORDER}
    for f in result.findings:
        if f.status in (Status.FAIL, Status.WARNING):
            counts[result.metadata[f.check_id].severity.value] += 1
    total = sum(counts.values()) or 1
    bar = "".join("<i style='width:%.2f%%;background:%s;display:inline-block;height:100%%'></i>" % (
        100 * n / total, SEV_COLORS[k]) for k, n in counts.items() if n)
    legend = " ".join("<span style='margin-right:10px'><span class=dot style='background:%s'></span>%s %d</span>"
                      % (SEV_COLORS[k], k, n) for k, n in counts.items() if n)
    return "<div class=bar style='height:12px;display:flex'>%s</div><div class=s style='margin-top:8px'>%s</div>" % (
        bar, legend)


def _categories(result: ScanResult) -> str:
    stats: dict[str, dict[str, int]] = {}
    for f in result.findings:
        cat = result.metadata[f.check_id].category
        st = stats.setdefault(cat, {"FAIL": 0, "WARNING": 0, "PASS": 0, "OTHER": 0})
        st[f.status.value if f.status.value in st else "OTHER"] += 1
    rows = []
    for cat, value in sorted(result.category_scores.items(), key=lambda kv: -(kv[1] or -1)):
        st = stats.get(cat, {})
        v = value or 0
        color = "#15803d" if v < 25 else "#c99400" if v < 50 else "#e0590b" if v < 75 else "#b42318"
        rows.append("<tr><td>%s</td><td style='width:38%%'><div class=bar><i style='width:%d%%;background:%s'></i>"
                    "</div></td><td>%s</td><td class=bad>%d</td><td style='color:#93370d'>%d</td><td class=ok>%d</td>"
                    "<td class=na>%d</td></tr>" % (escape(cat), v, color, _fmt(value), st.get("FAIL", 0),
                                                   st.get("WARNING", 0), st.get("PASS", 0), st.get("OTHER", 0)))
    return ("<table><tr><th>Category</th><th>Risk</th><th>Score</th><th>Fail</th><th>Warn</th><th>Pass</th>"
            "<th>N/E</th></tr>%s</table>" % "".join(rows))


def _tri(value, good_when=True) -> str:
    if value is None:
        return "<span class=na>-</span>"
    return "<span class=%s>%s</span>" % ("ok" if value == good_when else "bad", "yes" if value else "no")


def _hosts(result: ScanResult) -> str:
    rows = host_rows(result)
    if not rows:
        return ""
    scan = result.snapshot.host_scan
    out = ["<section><h2>Servers and clients</h2><p class=sub>%d host(s) targeted, %d reachable, as %s, in %ss "
           "(scope: %s, active in the last %s days).</p><div class=card style='padding:6px 8px'><table>"
           "<tr><th>Host</th><th>Role</th><th>OS</th><th>Signing req.</th><th>SMBv1</th><th>Admins</th>"
           "<th>Findings</th></tr>" % (scan.get("targets", len(rows)), scan.get("reachable", 0),
                                         escape(str(scan.get("identity", "?"))), scan.get("seconds", "?"),
                                         escape(str(scan.get("scope", "?"))), scan.get("active_days", "?"))]
    rows.sort(key=lambda r: (-len(r["issues"]), not r["reachable"], r["host"]))
    for r in rows[:MAX_ROWS * 2]:
        if not r["reachable"]:
            tags = "<span class=na>%s</span>" % escape(r["errors"] or "unreachable")
        else:
            tags = "".join("<span class=tag>%s</span>" % escape(i) for i in r["issues"]) or "<span class=ok>clean</span>"
        out.append("<tr><td class=wrap><b>%s</b></td><td>%s</td><td class=wrap>%s</td><td>%s</td><td>%s</td>"
                   "<td>%s</td><td class=wrap>%s</td></tr>" % (
                       escape(r["host"]), escape(r["role"]), escape(r["os"]), _tri(r["signing"]),
                       _tri(r["smb1"], False), "-" if r["admins"] is None else r["admins"], tags))
    out.append("</table></div></section>")
    return "".join(out)


def _paths(result: ScanResult) -> str:
    finding = next((f for f in result.findings if f.check_id == "ADS-PATH-001"), None)
    if finding is None or finding.status not in (Status.FAIL, Status.WARNING):
        return ""
    cut = [a for a in finding.affected_objects if a.identifier == "Choke point"]
    paths = [a for a in finding.affected_objects if a.identifier != "Choke point"]
    out = ["<section><h2>Attack paths to Tier 0</h2><p class=sub>%s</p><div class=card>" % escape(finding.explanation)]
    if cut:
        out.append("<div class=cut><b>Fix these %d choke point(s) to remove every path below:</b><ol>%s</ol></div>"
                   % (len(cut), "".join("<li class=path>%s</li>" % escape(a.location) for a in cut)))
    out.append("<table><tr><th>Start</th><th>Shortest path</th></tr>%s</table></div></section>" % "".join(
        "<tr><td><b>%s</b></td><td class='path wrap'>%s</td></tr>" % (escape(a.identifier), escape(a.location))
        for a in paths[:MAX_ROWS]))
    return "".join(out)


def to_html(result: ScanResult) -> str:
    snap = result.snapshot
    done, total = result.coverage
    counts = result.counts
    when = time.strftime("%d %b %Y %H:%M", time.localtime(snap.collected_at or time.time()))
    domain = snap.domain.get("dn", "?").replace("DC=", "").replace(",", ".")
    paths = next((f for f in result.findings if f.check_id == "ADS-PATH-001"), None)
    path_count = sum(1 for a in paths.affected_objects if a.identifier != "Choke point") if paths else 0
    parts = ["<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,"
             "initial-scale=1'><title>ADSentinel - %s</title><style>%s</style>" % (escape(domain), CSS),
             "<header><div class=brand><img src='data:image/png;base64,%s' width=32 height=32 alt=''>ADSentinel &middot; Active Directory security assessment</div>"
             "<h1>%s</h1><div class=meta><span>Domain controller <b>%s</b></span><span>Scanned <b>%s</b></span>"
             "<span>Identity <b>%s</b></span><span>Version <b>%s</b></span><span><b>Read-only</b> assessment</span>"
             "</div></header><main>" % (_logo(), escape(domain), escape(snap.server or "local"), escape(when),
                                       escape(str(snap.host_scan.get("identity", "current session"))), VERSION)]
    parts.append("<div class=grid>")
    parts.append("<div class='card kpi'><small>Risk score</small><div class=gauge>%s<div><div class=s>0 best, 100 worst"
                 "</div><div class=s>Maturity: <b>%s</b></div></div></div></div>" % (_gauge(result.global_score),
                                                                                  escape(result.maturity)))
    parts.append("<div class='card kpi'><small>Open findings</small><div class=v>%d</div>%s</div>" % (
        counts["FAIL"] + counts["WARNING"], _severity_bar(result)))
    parts.append("<div class='card kpi'><small>Coverage</small><div class=v>%d%%</div><div class=s>%d of %d checks "
                 "evaluated</div><div class=s>%d passed</div></div>" % (100 * done // max(total, 1), done, total,
                                                                        counts["PASS"]))
    hosts = snap.host_scan
    parts.append("<div class='card kpi'><small>Hosts / attack paths</small><div class=v>%s</div><div class=s>"
                 "hosts reachable of %s targeted</div><div class=s>%d principal(s) with a path to Tier 0</div></div>"
                 % (hosts.get("reachable", "-") if hosts else "-", hosts.get("targets", "-") if hosts else "-",
                    path_count))
    parts.append("</div>")
    top = sorted((f for f in result.findings if f.status == Status.FAIL),
                 key=lambda f: (ORDER[result.metadata[f.check_id].severity.value], f.check_id))[:8]
    if top:
        parts.append("<section><h2>Top risks</h2><div class=card style='padding:6px 8px'><table>")
        for f in top:
            m = result.metadata[f.check_id]
            parts.append("<tr><td class=fid style='width:120px'>%s</td><td style='width:90px' class='sev %s'>%s</td>"
                         "<td><b>%s</b><div class=s style='color:var(--muted)'>%s</div></td></tr>" % (
                             m.id, m.severity.value, m.severity.value, escape(m.title), escape(f.explanation)))
        parts.append("</table></div></section>")
    parts.append("<section><h2>Risk by category</h2><div class=card style='padding:6px 8px'>%s</div></section>"
                 % _categories(result))
    parts.append(_paths(result))
    parts.append(_hosts(result))
    parts.append("<section><h2>All checks</h2><div class=toolbar><input id=q placeholder='Search checks, objects, "
                 "hosts...'><button data-f=problems class=on>Problems</button><button data-f=fail>Failed</button>"
                 "<button data-f=ne>Not evaluated</button><button data-f=pass>Passed</button>"
                 "<button data-f=all>All</button></div>")
    ordered = sorted(result.findings, key=lambda f: (STATUS_ORDER[f.status],
                     ORDER[result.metadata[f.check_id].severity.value], f.check_id))
    for f in ordered:
        m = result.metadata[f.check_id]
        parts.append(
            "<details class=f data-status=%s%s><summary><span class=fid>%s</span><span class='sev %s'>%s</span>"
            "<span class=ft>%s</span><span class='chip %s'>%s</span></summary><div class=fb><p class=lead>%s</p>" % (
                f.status.value, " open" if f.status == Status.FAIL and ORDER[m.severity.value] <= 1 else "",
                m.id, m.severity.value, m.severity.value, escape(m.title), f.status.value,
                f.status.value.replace("_", " "), escape(f.explanation)))
        if f.affected_objects:
            shown = f.affected_objects[:MAX_ROWS]
            parts.append("<h4>Affected (%d%s)</h4><table>" % (
                len(f.affected_objects), ", first %d shown" % MAX_ROWS if len(f.affected_objects) > MAX_ROWS else ""))
            parts += ["<tr><td class=wrap style='width:32%%'><b>%s</b></td><td class=wrap>%s</td></tr>" % (
                escape(a.identifier), escape(a.location)) for a in shown]
            parts.append("</table>")
        parts.append("<h4>What is checked</h4><p>%s</p>" % escape(m.logic))
        if f.status in (Status.FAIL, Status.WARNING):
            parts.append("<h4>How to fix</h4><ol>%s</ol><h4>What may break</h4><p>%s</p>" % (
                "".join("<li>%s</li>" % escape(x) for x in m.remediation_steps), escape(m.impact_of_fix)))
            parts.append("<h4>False positives</h4><p>%s</p><h4>Detecting abuse</h4><p>%s</p>" % (
                escape(m.false_positive_notes), escape(m.detection_guidance)))
        refs = " &middot; ".join(["MITRE " + escape(x) for x in m.mitre_attack] +
                                 ["<a href='%s'>%s</a>" % (escape(r), escape(r.split("/")[2] if "//" in r else r))
                                  for r in m.references])
        if refs:
            parts.append("<h4>References</h4><p>%s</p>" % refs)
        parts.append("</div></details>")
    parts.append("</section>")
    if snap.unavailable or snap.skipped:
        parts.append("<section><h2>Coverage gaps</h2><div class=card style='padding:6px 8px'><table>"
                     "<tr><th>Data</th><th>Reason</th></tr>")
        for key, reason in snap.unavailable.items():
            parts.append("<tr><td>%s</td><td class=wrap>%s</td></tr>" % (escape(key), escape(reason)))
        for key in snap.skipped:
            parts.append("<tr><td>%s</td><td class=na>Module not selected</td></tr>" % escape(key))
        parts.append("</table></div></section>")
    parts.append("<footer>ADSentinel %s &middot; read-only assessment &middot; generated %s</footer></main>"
                 "<script>%s</script></html>" % (VERSION, escape(when), SCRIPT))
    return "".join(parts)
