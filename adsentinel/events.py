"""Hardening readiness from the DC's own event logs (read-only, built-in wevtutil).

Answers "what breaks if I enforce it?" before you enforce LDAP signing, block NTLMv1 or
drop RC4 from Kerberos:

* Directory Service 2889 / 2887 - clients doing unsigned SASL or clear-text simple binds
  (2889 needs 'LDAP Interface Events' diagnostics = 2; 2887 is the daily summary)
* Security 4624 with LmPackageName 'NTLM V1' - NTLMv1 logons
* Security 4768 / 4769 with TicketEncryptionType 0x17/0x18 - RC4 tickets

Only aggregated counts per client/account are kept. No event text is stored.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Any, Callable

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
MAX_EVENTS = 20000


def _window(days: int) -> str:
    return "TimeCreated[timediff(@SystemTime) <= %d]" % (days * 86400 * 1000)


def queries(days: int) -> dict[str, tuple[str, str]]:
    w = _window(days)
    rc4 = " or ".join("Data[@Name='TicketEncryptionType']='%s'" % v for v in ("0x17", "0x18"))
    return {
        "ldap": ("Directory Service", "*[System[(EventID=2889 or EventID=2887) and %s]]" % w),
        "ntlmv1": ("Security", "*[System[EventID=4624 and %s]] and "
                               "*[EventData[Data[@Name='LmPackageName']='NTLM V1']]" % w),
        "rc4": ("Security", "*[System[(EventID=4768 or EventID=4769) and %s]] and "
                            "*[EventData[%s]]" % (w, rc4)),
    }


def run_wevtutil(log: str, xpath: str) -> str:
    exe = shutil.which("wevtutil")
    if sys.platform != "win32" or not exe:
        raise OSError("wevtutil is only available on Windows")
    proc = subprocess.run([exe, "qe", log, "/q:" + xpath, "/f:xml", "/rd:true", "/c:%d" % MAX_EVENTS],
                          capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise OSError((proc.stderr or proc.stdout).strip()[:300] or "wevtutil failed")
    return proc.stdout


def parse_events(text: str) -> list[dict[str, Any]]:
    out = []
    for chunk in re.findall(r"<Event[ >].*?</Event>", text or "", re.S):
        try:
            root = ET.fromstring(chunk)
        except ET.ParseError:
            continue
        event_id = int(root.findtext("%sSystem/%sEventID" % (NS, NS)) or 0)
        named, positional = {}, []
        for data in root.iter(NS + "Data"):
            if data.get("Name"):
                named[data.get("Name")] = (data.text or "").strip()
            else:
                positional.append((data.text or "").strip())
        out.append({"id": event_id, "named": named, "data": positional})
    return out


def _ip(text: str) -> str:
    text = text.strip()
    if text.startswith("["):
        return text[1:].split("]")[0]
    return text.rsplit(":", 1)[0] if text.count(":") == 1 else text


def summarize_ldap(events: list[dict[str, Any]]) -> dict[str, Any]:
    clients: Counter = Counter()
    simple = unsigned = 0
    for e in events:
        if e["id"] == 2889 and len(e["data"]) >= 3:
            kind = "simple bind without TLS" if e["data"][2] == "1" else "unsigned SASL bind"
            clients[(_ip(e["data"][0]), e["data"][1], kind)] += 1
        elif e["id"] == 2887 and len(e["data"]) >= 2:
            try:
                simple += int(e["data"][0])
                unsigned += int(e["data"][1])
            except ValueError:
                pass
    return {"clients": [{"client": c, "account": a, "kind": k, "count": n}
                        for (c, a, k), n in clients.most_common(500)],
            "daily_simple": simple, "daily_unsigned": unsigned}


def summarize_ntlmv1(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: Counter = Counter()
    for e in events:
        n = e["named"]
        seen[("%s\\%s" % (n.get("TargetDomainName", ""), n.get("TargetUserName", "")),
              n.get("WorkstationName", "") or n.get("IpAddress", ""))] += 1
    return [{"account": a, "source": w, "count": c} for (a, w), c in seen.most_common(500)]


def summarize_rc4(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: Counter = Counter()
    for e in events:
        n = e["named"]
        service = n.get("ServiceName", "krbtgt" if e["id"] == 4768 else "")
        seen[(n.get("TargetUserName", ""), service, _ip(n.get("IpAddress", "").replace("::ffff:", "")),
              n.get("TicketEncryptionType", ""))] += 1
    return [{"account": a, "service": s, "client": c, "etype": t, "count": n}
            for (a, s, c, t), n in seen.most_common(500)]


def collect(days: int = 7, runner: Callable[[str, str], str] = run_wevtutil) -> dict[str, Any]:
    result: dict[str, Any] = {"days": days, "errors": {}}
    for key, (log, xpath) in queries(days).items():
        try:
            events = parse_events(runner(log, xpath))
        except Exception as exc:
            result["errors"][key] = "%s: %s" % (type(exc).__name__, exc)
            continue
        result["capped_" + key] = len(events) >= MAX_EVENTS
        if key == "ldap":
            result["ldap"] = summarize_ldap(events)
        elif key == "ntlmv1":
            result["ntlmv1"] = summarize_ntlmv1(events)
        else:
            result["rc4"] = summarize_rc4(events)
    return result
