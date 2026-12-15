# ADR-0003 — desktop ui

Status • Draft for implementation qualification

Select PySide6. A worker will own scan execution and send progress to the Qt main thread. Both front ends share the engine. This avoids duplicating finding or scoring logic. Offline Qt plugin packaging, screen size and responsiveness are release tests.
