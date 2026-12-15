"""Generator for deterministic THIRD_PARTY_NOTICES.md attribution documents."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from .models import ScanResult
from .spdx import get_license_info


def render_third_party_notices(result: ScanResult, project_name: str = "") -> str:
    """Render a deterministic ``THIRD_PARTY_NOTICES.md`` Markdown document from a ScanResult."""
    title_name = project_name or Path(result.root_path).name
    lines: list[str] = [
        "# Third-Party Software Notices",
        "",
        f"This file lists third-party dependencies detected for **{title_name}**.",
        f"Project outbound license: `{result.outbound_license}`.",
        "",
    ]

    if not result.dependencies:
        lines.append("No third-party dependencies were detected.")
        lines.append("")
        return "\n".join(lines)

    # Summary table grouped by SPDX expression
    counts = Counter(dep.spdx_expression for dep in result.dependencies)
    lines.extend(
        [
            "## License Summary",
            "",
            "| License (SPDX) | Category | Packages |",
            "| --- | --- | ---: |",
        ]
    )
    for spdx_expr, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        cat = get_license_info(spdx_expr).category.value
        lines.append(f"| `{spdx_expr}` | {cat} | {count} |")

    lines.extend(["", "## Dependency Attributions", ""])

    for dep in result.dependencies:
        ver_label = f" ({dep.version})" if dep.version else ""
        lines.append(f"### {dep.name}{ver_label}")
        lines.append("")
        lines.append(f"- **License:** `{dep.spdx_expression}`")
        lines.append(f"- **Ecosystem:** {dep.ecosystem}")
        if dep.author:
            lines.append(f"- **Author:** {dep.author}")
        if dep.copyright_notice:
            lines.append(f"- **Copyright:** {dep.copyright_notice}")
        if dep.homepage:
            lines.append(f"- **Homepage:** {dep.homepage}")
        if dep.source_file:
            lines.append(f"- **Detected in:** `{Path(dep.source_file).name}`")
        if dep.license_text_snippet:
            lines.append("")
            lines.append("```text")
            lines.append(dep.license_text_snippet)
            lines.append("```")
        lines.append("")

    return "\n".join(lines)


def write_third_party_notices(
    result: ScanResult,
    output_path: Path | str,
    project_name: str = "",
) -> Path:
    """Write ``THIRD_PARTY_NOTICES.md`` to ``output_path`` and return the written path."""
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    content = render_third_party_notices(result, project_name=project_name)
    dest.write_text(content, encoding="utf-8")
    return dest
