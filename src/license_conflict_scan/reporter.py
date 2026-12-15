"""Text, JSON, and Markdown formatters for scan reports and compatibility matrices."""

from __future__ import annotations

import json
from typing import Any

from .models import CompatibilityFinding, ConflictSeverity, ScanResult

_STATUS_TAG = {
    ConflictSeverity.OK: "OK",
    ConflictSeverity.WARN: "WARN",
    ConflictSeverity.CONFLICT: "CONFLICT",
}


def format_scan_text(result: ScanResult) -> str:
    """Render a concise, aligned plain-text report suitable for terminals and CI logs."""
    counts = result.summary_counts()
    lines = [
        f"Target:           {result.root_path}",
        f"Outbound license: {result.outbound_license} ({result.outbound_source})",
        f"Scanned files:    {len(result.scanned_files)}",
        (
            f"Summary:          {counts['total']} total | "
            f"{counts['ok']} ok | {counts['warn']} warn | "
            f"{counts['conflict']} conflict | {counts['unknown']} unknown"
        ),
        "",
    ]

    if result.findings:
        rows = [
            (
                _STATUS_TAG[f.status],
                f.dependency.name,
                f.dependency.version or "-",
                f.dependency.ecosystem,
                f.dependency.spdx_expression,
                f.reason,
            )
            for f in result.findings
        ]
        headers = ("STATUS", "PACKAGE", "VERSION", "ECOSYSTEM", "SPDX", "REASON")
        widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(5)]
        # Cap column widths for clean readability
        widths = [min(w, cap) for w, cap in zip(widths, (10, 28, 16, 10, 24), strict=True)]
        header_line = "  ".join(headers[i].ljust(widths[i]) for i in range(5)) + f"  {headers[5]}"
        sep_line = "  ".join("-" * widths[i] for i in range(5)) + "  " + "-" * 24
        lines.append(header_line)
        lines.append(sep_line)
        for row in rows:
            prefix = "  ".join(row[i][: widths[i]].ljust(widths[i]) for i in range(5))
            lines.append(f"{prefix}  {row[5]}")
    else:
        lines.append("No dependencies detected.")

    if result.errors:
        lines.extend(["", "Errors:"])
        for err in result.errors:
            lines.append(f"  - {err}")

    return "\n".join(lines)


def format_scan_json(result: ScanResult) -> str:
    """Render ScanResult as deterministic indented JSON."""
    return json.dumps(result.to_dict(), indent=2, sort_keys=False)


def format_scan_markdown(result: ScanResult) -> str:
    """Render ScanResult as a Markdown report suitable for pull requests."""
    counts = result.summary_counts()
    lines = [
        "# License Compatibility Scan",
        "",
        f"- **Outbound license:** `{result.outbound_license}` (`{result.outbound_source}`)",
        f"- **Dependencies:** {counts['total']} total "
        f"({counts['ok']} ok, {counts['warn']} warn, {counts['conflict']} conflict, "
        f"{counts['unknown']} unknown)",
        "",
    ]
    if result.findings:
        lines.extend(
            [
                "| Status | Package | Version | Ecosystem | License (SPDX) | Reason |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in result.findings:
            dep = f.dependency
            lines.append(
                f"| {_STATUS_TAG[f.status]} | `{dep.name}` | `{dep.version or '-'}` | "
                f"{dep.ecosystem} | `{dep.spdx_expression}` | {f.reason} |"
            )
    else:
        lines.append("No dependencies detected.")
    return "\n".join(lines)


def format_finding_text(finding: CompatibilityFinding) -> str:
    """Format a single `check` command finding as text."""
    return "\n".join(
        [
            f"Inbound:   {finding.dependency.spdx_expression}",
            f"Outbound:  {finding.outbound_license}",
            f"Status:    {_STATUS_TAG[finding.status]}",
            f"Rule:      {finding.rule_applied}",
            f"Reason:    {finding.reason}",
        ]
    )


def format_matrix_text(matrix: dict[str, dict[str, str]]) -> str:
    """Render the built-in SPDX compatibility matrix as an aligned ASCII table."""
    if not matrix:
        return ""
    first_row = next(iter(matrix.values()))
    outbounds = list(first_row.keys())
    in_width = max(len("INBOUND \\ OUTBOUND"), *(len(k) for k in matrix))
    col_widths = [max(len(col), 8) for col in outbounds]

    header = (
        "INBOUND \\ OUTBOUND".ljust(in_width)
        + "  "
        + "  ".join(col.ljust(w) for col, w in zip(outbounds, col_widths, strict=True))
    )
    sep = "-" * in_width + "  " + "  ".join("-" * w for w in col_widths)
    lines = [header, sep]
    for inbound, cols in matrix.items():
        cells = [cols[o].upper().ljust(w) for o, w in zip(outbounds, col_widths, strict=True)]
        lines.append(inbound.ljust(in_width) + "  " + "  ".join(cells))
    return "\n".join(lines)


def format_matrix_markdown(matrix: dict[str, dict[str, str]]) -> str:
    """Render the compatibility matrix as a Markdown table."""
    if not matrix:
        return ""
    outbounds = list(next(iter(matrix.values())).keys())
    header = "| Inbound \\ Outbound | " + " | ".join(f"`{o}`" for o in outbounds) + " |"
    sep = "| --- | " + " | ".join("---" for _ in outbounds) + " |"
    lines = [header, sep]
    for inbound, cols in matrix.items():
        cells = " | ".join(cols[o].upper() for o in outbounds)
        lines.append(f"| `{inbound}` | {cells} |")
    return "\n".join(lines)


def format_json(payload: Any) -> str:
    """Serialize any JSON-compatible payload cleanly."""
    return json.dumps(payload, indent=2)
