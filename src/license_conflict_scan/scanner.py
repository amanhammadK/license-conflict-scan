"""Repository discovery, dependency enrichment, and compatibility scan orchestrator."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from pathlib import Path

from .matrix import PolicyConfig, evaluate_dependency
from .models import DependencyRecord, ScanResult
from .parsers import (
    ParsedManifest,
    canonical_pkg_name,
    detect_repo_license_file,
    is_sbom_json_dict,
    parse_package_json,
    parse_package_lock_json,
    parse_pyproject_toml,
    parse_requirements_txt,
    parse_sbom_json,
    parse_wheel_archive,
    parse_wheel_metadata_file,
)
from .spdx import normalize_single_license

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".tox",
        ".nox",
        "build",
        "dist",
    }
)


@dataclass(frozen=True)
class ScanOptions:
    """Configuration options controlling a repository scan."""

    outbound_license: str | None = None
    include_dev: bool = False
    policy: PolicyConfig = PolicyConfig()
    wheel_dirs: tuple[Path, ...] = ()


def _collect_wheel_metadata_index(dirs: tuple[Path, ...]) -> dict[str, DependencyRecord]:
    """Scan wheel / site-packages / .dist-info directories to build a lookup table."""
    index: dict[str, DependencyRecord] = {}
    for base in dirs:
        if not base.exists():
            continue
        if base.is_file():
            try:
                if base.name == "METADATA":
                    parsed = parse_wheel_metadata_file(base)
                elif base.suffix == ".whl":
                    parsed = parse_wheel_archive(base)
                else:
                    continue
                for rec in parsed.dependencies:
                    index[canonical_pkg_name(rec.name)] = rec
            except OSError:
                continue
            continue

        for root, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
            root_path = Path(root)
            if root_path.name.endswith(".dist-info") and "METADATA" in filenames:
                try:
                    parsed = parse_wheel_metadata_file(root_path / "METADATA")
                    for rec in parsed.dependencies:
                        index[canonical_pkg_name(rec.name)] = rec
                except OSError:
                    continue
            for fname in filenames:
                if fname.endswith(".whl"):
                    try:
                        parsed = parse_wheel_archive(root_path / fname)
                        for rec in parsed.dependencies:
                            index[canonical_pkg_name(rec.name)] = rec
                    except Exception:  # noqa: BLE001
                        continue
    return index


def _discover_targets(target: Path) -> list[Path]:
    """Find scannable manifests, lockfiles, wheel metadata, and SBOM JSON files."""
    if target.is_file():
        return [target]

    discovered: list[Path] = []
    for root, dirnames, filenames in os.walk(target):
        root_path = Path(root)
        # Allow scanning inside .dist-info if directly present under target, skip noisy dirs.
        dirnames[:] = sorted(
            d for d in dirnames if d not in _IGNORED_DIRS and not d.startswith(".venv")
        )
        for fname in sorted(filenames):
            fpath = root_path / fname
            lower = fname.lower()
            is_manifest = lower in ("pyproject.toml", "package.json", "package-lock.json")
            is_req = lower == "requirements.txt" or (
                lower.startswith("requirements") and lower.endswith(".txt")
            )
            is_wheel_meta = (
                fname == "METADATA" and root_path.name.endswith(".dist-info")
            ) or lower.endswith(".whl")
            is_sbom = lower.endswith(".json") and any(
                tag in lower for tag in ("sbom", "bom", "spdx", "cyclonedx")
            )
            if is_manifest or is_req or is_wheel_meta or is_sbom:
                discovered.append(fpath)
    return discovered


def _parse_single_file(path: Path, include_dev: bool) -> ParsedManifest | None:
    lower = path.name.lower()
    if lower == "pyproject.toml":
        return parse_pyproject_toml(path, include_dev=include_dev)
    if lower == "package.json":
        return parse_package_json(path, include_dev=include_dev)
    if lower == "package-lock.json":
        return parse_package_lock_json(path, include_dev=include_dev)
    if lower == "requirements.txt" or (lower.startswith("requirements") and lower.endswith(".txt")):
        return parse_requirements_txt(path, include_dev=include_dev)
    if path.name == "METADATA" or path.name == "PKG-INFO":
        return parse_wheel_metadata_file(path)
    if lower.endswith(".whl"):
        return parse_wheel_archive(path)
    if lower.endswith(".json"):
        try:
            raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
        if is_sbom_json_dict(raw):
            return parse_sbom_json(path)
        return None
    return None


def _merge_dependency(existing: DependencyRecord, incoming: DependencyRecord) -> DependencyRecord:
    """Merge two records for the same package, preferring resolved SPDX license & metadata."""
    use_incoming_license = existing.spdx_expression in (
        "",
        "UNKNOWN",
    ) and incoming.spdx_expression not in ("", "UNKNOWN")
    return replace(
        existing,
        version=existing.version
        if (existing.version and not existing.version.startswith(("^", "~", ">", "<", "=")))
        else (incoming.version or existing.version),
        raw_license=incoming.raw_license if use_incoming_license else existing.raw_license,
        spdx_expression=(
            incoming.spdx_expression if use_incoming_license else existing.spdx_expression
        ),
        homepage=existing.homepage or incoming.homepage,
        author=existing.author or incoming.author,
        copyright_notice=existing.copyright_notice or incoming.copyright_notice,
        license_text_snippet=existing.license_text_snippet or incoming.license_text_snippet,
        is_dev=existing.is_dev and incoming.is_dev,
    )


def scan_path(target: Path | str, options: ScanOptions | None = None) -> ScanResult:
    """Scan a directory or single manifest/metadata/SBOM file and evaluate compatibility."""
    opts = options or ScanOptions()
    root_path = Path(target).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Target path does not exist: {root_path}")

    scanned_files: list[str] = []
    errors: list[str] = []
    outbound_license = ""
    outbound_source = ""

    if opts.outbound_license:
        outbound_license = normalize_single_license(opts.outbound_license)
        outbound_source = "cli:--outbound"

    # Build index of wheel METADATA from explicit --wheel-dir paths and any local .venv
    wheel_search_dirs = list(opts.wheel_dirs)
    if root_path.is_dir():
        for venv_name in (".venv", "venv"):
            venv_dir = root_path / venv_name
            if venv_dir.is_dir():
                wheel_search_dirs.append(venv_dir)
    wheel_index = _collect_wheel_metadata_index(tuple(wheel_search_dirs))

    targets = _discover_targets(root_path)
    # Process lockfiles & wheel METADATA alongside manifests, merging cleanly.
    merged: dict[tuple[str, str], DependencyRecord] = {}
    wheel_direct_records: list[DependencyRecord] = []

    for fpath in targets:
        try:
            parsed = _parse_single_file(fpath, include_dev=opts.include_dev)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{fpath}: {exc}")
            continue
        if parsed is None:
            continue

        scanned_files.append(str(fpath))
        if not outbound_license and parsed.outbound_license:
            outbound_license = parsed.outbound_license
            outbound_source = str(fpath)

        for dep in parsed.dependencies:
            if fpath.name == "METADATA" or fpath.suffix == ".whl":
                wheel_index.setdefault(canonical_pkg_name(dep.name), dep)
                wheel_direct_records.append(dep)
            key = (dep.ecosystem, canonical_pkg_name(dep.name))
            if key in merged:
                merged[key] = _merge_dependency(merged[key], dep)
            else:
                merged[key] = dep

    # Enrich Python dependencies from wheel METADATA index when license is UNKNOWN.
    final_deps: list[DependencyRecord] = []
    for dep in merged.values():
        if dep.ecosystem == "python" and dep.spdx_expression in ("", "UNKNOWN"):
            meta_rec = wheel_index.get(canonical_pkg_name(dep.name))
            if meta_rec is not None:
                dep = _merge_dependency(dep, meta_rec)
        final_deps.append(dep)

    final_deps.sort(key=lambda d: (d.ecosystem, d.name.lower(), d.version))

    # Fallback: detect outbound license from root LICENSE/COPYING file.
    if not outbound_license and root_path.is_dir():
        file_spdx, file_src = detect_repo_license_file(root_path)
        if file_spdx:
            outbound_license = file_spdx
            outbound_source = file_src

    if not outbound_license:
        outbound_license = "UNKNOWN"
        outbound_source = "undeclared"

    findings = [
        evaluate_dependency(dep, outbound_license, policy=opts.policy) for dep in final_deps
    ]

    return ScanResult(
        root_path=str(root_path),
        outbound_license=outbound_license,
        outbound_source=outbound_source,
        dependencies=final_deps,
        findings=findings,
        scanned_files=scanned_files,
        errors=errors,
    )
