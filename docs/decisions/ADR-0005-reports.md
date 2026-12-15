# ADR-0005 — reports

Status • Draft for implementation qualification

Use versioned JSON as the machine-readable report and self-contained HTML for administrators. CSV will flatten the same findings for tabular review. Escape operator and directory strings in HTML and neutralize spreadsheet formulas on CSV export. Test exports with malformed strings, partial scans and secret-bearing fixtures. PDF is optional.
