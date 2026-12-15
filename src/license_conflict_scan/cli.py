"""Command-line interface for license-conflict-scan."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .matrix import (
    PolicyConfig,
    build_compatibility_matrix,
    evaluate_dependency,
)
from .models import ConflictSeverity, DependencyRecord
from .notices import write_third_party_notices
from .reporter import (
    format_finding_text,
    format_json,
    format_matrix_markdown,
    format_matrix_text,
    format_scan_json,
    format_scan_markdown,
    format_scan_text,
)
from .scanner import ScanOptions, scan_path
from .spdx import normalize_single_license, normalize_spdx_expression


def _build_policy(args: argparse.Namespace) -> PolicyConfig:
    allow = frozenset(normalize_single_license(x) for x in getattr(args, "allow", []) or [])
    deny = frozenset(normalize_single_license(x) for x in getattr(args, "deny", []) or [])
    return PolicyConfig(
        strict_weak_copyleft=bool(getattr(args, "strict_weak_copyleft", False)),
        fail_on_unknown=bool(getattr(args, "fail_on_unknown", False)),
        allow_licenses=allow,
        deny_licenses=deny,
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="license-conflict-scan",
        description=(
            "Scan local repositories, lockfiles, wheel METADATA, and SBOM JSON files to "
            "normalize SPDX expressions, check outbound license compatibility, and generate "
            "THIRD_PARTY_NOTICES.md."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    # --- scan ---
    scan_p = subparsers.add_parser(
        "scan",
        help="Scan a directory, manifest, wheel METADATA, or SBOM JSON for license conflicts.",
    )
    scan_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository directory or single manifest/metadata/SBOM file (default: current dir).",
    )
    scan_p.add_argument(
        "--outbound",
        help="Override declared outbound SPDX license (e.g. MIT, Apache-2.0, GPL-3.0).",
    )
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output report format (default: text).",
    )
    scan_p.add_argument(
        "--fail-on-conflict",
        action="store_true",
        help="Exit with code 1 if any license conflict is detected.",
    )
    scan_p.add_argument(
        "--fail-on-unknown",
        action="store_true",
        help="Treat unknown/missing licenses as conflicts and exit with code 1 if present.",
    )
    scan_p.add_argument(
        "--fail-on-warn",
        action="store_true",
        help="Exit with code 1 if any warning or conflict is detected.",
    )
    scan_p.add_argument(
        "--strict-weak-copyleft",
        action="store_true",
        help="Treat weak copyleft (MPL-2.0, LGPL-3.0) under permissive outbound as CONFLICT.",
    )
    scan_p.add_argument(
        "--include-dev",
        action="store_true",
        help="Include development and test dependencies.",
    )
    scan_p.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="SPDX",
        help="Explicitly allow an SPDX license ID (repeatable).",
    )
    scan_p.add_argument(
        "--deny",
        action="append",
        default=[],
        metavar="SPDX",
        help="Explicitly deny an SPDX license ID (repeatable).",
    )
    scan_p.add_argument(
        "--wheel-dir",
        action="append",
        default=[],
        metavar="PATH",
        help="Additional site-packages, .dist-info, or .whl path to resolve Python licenses.",
    )
    scan_p.add_argument(
        "--notices",
        metavar="FILE",
        help="Also write a THIRD_PARTY_NOTICES.md file to this path.",
    )

    # --- notices ---
    notices_p = subparsers.add_parser(
        "notices",
        help="Generate a THIRD_PARTY_NOTICES.md file for a repository.",
    )
    notices_p.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Repository directory or manifest file to scan (default: current dir).",
    )
    notices_p.add_argument(
        "-o",
        "--output",
        default="THIRD_PARTY_NOTICES.md",
        help="Destination path for generated Markdown file (default: THIRD_PARTY_NOTICES.md).",
    )
    notices_p.add_argument(
        "--outbound",
        help="Override declared outbound license in the notice header.",
    )
    notices_p.add_argument(
        "--include-dev",
        action="store_true",
        help="Include development dependencies in generated notices.",
    )
    notices_p.add_argument(
        "--wheel-dir",
        action="append",
        default=[],
        metavar="PATH",
        help="Additional site-packages or .dist-info path to resolve Python licenses.",
    )
    notices_p.add_argument(
        "--project-name",
        default="",
        help="Custom project name for the notice header.",
    )

    # --- check ---
    check_p = subparsers.add_parser(
        "check",
        help="Check compatibility of an inbound SPDX expression against an outbound license.",
    )
    check_p.add_argument(
        "inbound",
        help="Inbound dependency license string or SPDX expression (e.g. 'MIT OR GPL-3.0').",
    )
    check_p.add_argument(
        "--outbound",
        required=True,
        help="Target project outbound license (e.g. MIT, Apache-2.0, GPL-3.0).",
    )
    check_p.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    check_p.add_argument(
        "--strict-weak-copyleft",
        action="store_true",
        help="Treat weak copyleft under permissive outbound as CONFLICT.",
    )
    check_p.add_argument(
        "--fail-on-conflict",
        action="store_true",
        help="Exit with code 1 if the check result is CONFLICT.",
    )
    check_p.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="SPDX",
        help="Explicitly allow an SPDX license ID (repeatable).",
    )
    check_p.add_argument(
        "--deny",
        action="append",
        default=[],
        metavar="SPDX",
        help="Explicitly deny an SPDX license ID (repeatable).",
    )

    # --- matrix ---
    matrix_p = subparsers.add_parser(
        "matrix",
        help="Display the built-in SPDX license compatibility matrix.",
    )
    matrix_p.add_argument(
        "--outbound",
        help="Filter matrix columns to a single outbound license.",
    )
    matrix_p.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Output format (default: text).",
    )
    matrix_p.add_argument(
        "--strict-weak-copyleft",
        action="store_true",
        help="Display weak copyleft under permissive/proprietary as CONFLICT.",
    )

    # --- normalize ---
    norm_p = subparsers.add_parser(
        "normalize",
        help="Normalize a raw license label, Trove classifier, or expression to canonical SPDX.",
    )
    norm_p.add_argument(
        "expression",
        help="Raw license string or Trove classifier to normalize.",
    )

    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    policy = _build_policy(args)
    wheel_dirs = tuple(Path(p) for p in (args.wheel_dir or []))
    options = ScanOptions(
        outbound_license=args.outbound,
        include_dev=bool(args.include_dev),
        policy=policy,
        wheel_dirs=wheel_dirs,
    )
    try:
        result = scan_path(Path(args.path), options=options)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.notices:
        write_third_party_notices(result, Path(args.notices))

    if args.format == "json":
        print(format_scan_json(result))
    elif args.format == "markdown":
        print(format_scan_markdown(result))
    else:
        print(format_scan_text(result))

    if args.fail_on_conflict and result.has_conflicts:
        return 1
    if args.fail_on_unknown and result.has_unknown:
        return 1
    if args.fail_on_warn and (result.has_warnings or result.has_conflicts):
        return 1
    return 0


def _cmd_notices(args: argparse.Namespace) -> int:
    wheel_dirs = tuple(Path(p) for p in (args.wheel_dir or []))
    options = ScanOptions(
        outbound_license=args.outbound,
        include_dev=bool(args.include_dev),
        wheel_dirs=wheel_dirs,
    )
    try:
        result = scan_path(Path(args.path), options=options)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    written = write_third_party_notices(
        result,
        Path(args.output),
        project_name=args.project_name,
    )
    print(f"Wrote {len(result.dependencies)} dependency notice(s) to {written}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    policy = _build_policy(args)
    normalized = normalize_spdx_expression(args.inbound)
    dep = DependencyRecord(
        name="expression",
        raw_license=args.inbound,
        spdx_expression=normalized,
        ecosystem="spdx",
    )
    finding = evaluate_dependency(dep, args.outbound, policy=policy)
    if args.format == "json":
        print(format_json(finding.to_dict()))
    else:
        print(format_finding_text(finding))

    if args.fail_on_conflict and finding.status == ConflictSeverity.CONFLICT:
        return 1
    return 0


def _cmd_matrix(args: argparse.Namespace) -> int:
    policy = PolicyConfig(strict_weak_copyleft=bool(args.strict_weak_copyleft))
    matrix = build_compatibility_matrix(outbound_filter=args.outbound, policy=policy)
    if args.format == "json":
        print(format_json(matrix))
    elif args.format == "markdown":
        print(format_matrix_markdown(matrix))
    else:
        print(format_matrix_text(matrix))
    return 0


def _cmd_normalize(args: argparse.Namespace) -> int:
    print(normalize_spdx_expression(args.expression))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    handlers = {
        "scan": _cmd_scan,
        "notices": _cmd_notices,
        "check": _cmd_check,
        "matrix": _cmd_matrix,
        "normalize": _cmd_normalize,
    }
    return handlers[args.command](args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
