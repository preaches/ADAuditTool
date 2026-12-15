# ADSentinel architecture

## Scope and flow

Phase 1 freezes the Python contracts for a read-only domain posture audit. The executable functionality in this phase is the data model, the LDAP search façade and the offline tests. The diagram shows the intended runtime.

```mermaid
flowchart LR
  CLI --> Coordinator
  GUI --> Coordinator
  Coordinator --> Collectors
  Collectors --> Cache[(Local SQLite)]
  Cache --> Checks
  Checks --> Scoring
  Scoring --> Graph[Offline relationship summaries]
  Graph --> Reporting
  Reporting --> CLI
  Reporting --> GUI
```

## Collection boundary

The coordinator will resolve the operator's selected domain and DC against an explicit scan scope. Each collector will receive only its required evidence request. A single scheduler will own timeouts, cancellation, page pacing and per-host concurrency. A collector streams typed records. Search transports stay inside the collection layer. The LDAP façade accepts a reviewed projection of posture attributes. A new attribute requires review of its sensitivity and its use by a check.

## Evidence lifecycle

The coordinator will create a run in the selected local output directory. SQLite will store normalized evidence in bounded transactions keyed by run, source and object. Each dataset will carry its collection outcome so interrupted paging, unreadable attributes and unavailable services remain distinguishable from complete empty results. Only sanitized values may cross the cache boundary. Logs will record time, target, request type, counts and outcome. Raw entries, credentials and secret values are excluded. The coordinator will publish a completed snapshot only after committing its coverage information.

## Checks and reporting

BaseCheck declares its identifier, metadata and evidence requirements. Its run method reads a local CheckContext and returns findings. A finding links a status to evidence and affected objects. The engine will isolate check failures, record timing, and distinguish missing evidence from a passing result. Pack updates will carry declarative, versioned data. Executable check plugins ship with the application.

Scores will show coverage alongside severity. Offline relationship summaries will help owners review privileged membership and delegation. Reports will use the same findings as the CLI and desktop UI. Comparisons will match stable object and check identifiers and consider collection coverage before labelling a finding fixed. Remediation exports will be separate files for administrator review and manual execution.

## Delivery sequence

Phase 2 defines rules and scoring. Phase 3 supplies bounded collectors, persistence and integration tests. Phase 4 evaluates checks and snapshot differences. Phases 5 and 6 deliver reports and the two front ends. Phase 7 qualifies the offline build on Windows. Phase 8 documents the release. Each later adapter needs its own safety review before connection to a directory.

## Interface ownership

The authoritative signatures and types live in [core.py](../adsentinel/core.py) and [ldap_reader.py](../adsentinel/ldap_reader.py). Changes to these contracts require a compatibility review of collectors, checks and persisted evidence. The [safety case](SAFETY_CASE.md) records the verified scope of Gate 1.

## v1.0 runtime

```mermaid
flowchart LR
  UI[Desktop window] --> Scan
  CLI --> Scan
  Scan --> LDAP[LDAP collector<br/>wldap32, Negotiate]
  Scan --> Local[DC registry, SYSVOL]
  Scan --> Modules
  Modules --> Hosts[Remote hosts<br/>LogonUser netonly + impersonation<br/>SMB negotiate, NetAPI, remote registry, pipes]
  Modules --> TLS[TLS prober / BSI]
  Modules --> Events[DC event logs<br/>readiness]
  Modules --> Pwd[Shared passwords<br/>names only]
  LDAP --> Snapshot[(snapshot.json)]
  Local --> Snapshot
  Hosts --> Snapshot
  TLS --> Snapshot
  Events --> Snapshot
  Pwd --> Snapshot
  Snapshot --> Checks[118 checks]
  Checks --> Graph[Attack-path graph + min-cut]
  Checks --> Reports[report.html / report.json / fix scripts]
```

Every module records why it could not collect (`unavailable`) or that the operator did not select it
(`skipped`). Checks over a skipped module produce no finding; checks over unavailable data are
NOT_EVALUATED. The snapshot carries a schema number, so snapshots from v0.1 can still be
re-analysed: their missing datasets are marked unavailable instead of passing.
