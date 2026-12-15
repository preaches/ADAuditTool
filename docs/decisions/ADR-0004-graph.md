# ADR-0004 — graph

Status • Draft for implementation qualification

Select NetworkX for offline directed membership and delegation summaries. Retain the source evidence identifier with each relationship, handle cycles and preserve incomplete coverage. Materialize only the selected relationship subset from SQLite. Benchmark peak memory against the large-domain target before accepting this dependency for release.
