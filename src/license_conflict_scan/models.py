"""Core data structures for license scanning and compatibility analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class LicenseCategory(str, Enum):
    """Broad compliance classification for an SPDX license."""

    PUBLIC_DOMAIN = "public_domain"
    PERMISSIVE = "permissive"
    WEAK_COPYLEFT = "weak_copyleft"
    STRONG_COPYLEFT = "strong_copyleft"
    NETWORK_COPYLEFT = "network_copyleft"
    PROPRIETARY = "proprietary"
    UNKNOWN = "unknown"


class ConflictSeverity(str, Enum):
    """Outcome of checking a dependency license against the outbound project license."""

    OK = "ok"
    WARN = "warn"
    CONFLICT = "conflict"


@dataclass(frozen=True)
class DependencyRecord:
    """A single dependency extracted from a manifest, lockfile, wheel metadata, or SBOM."""

    name: str
    version: str = ""
    raw_license: str = ""
    spdx_expression: str = "UNKNOWN"
    source_file: str = ""
    ecosystem: str = "unknown"
    homepage: str = ""
    author: str = ""
    copyright_notice: str = ""
    license_text_snippet: str = ""
    is_dev: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "raw_license": self.raw_license,
            "spdx_expression": self.spdx_expression,
            "source_file": self.source_file,
            "ecosystem": self.ecosystem,
            "homepage": self.homepage,
            "author": self.author,
            "copyright_notice": self.copyright_notice,
            "is_dev": self.is_dev,
        }


@dataclass(frozen=True)
class CompatibilityFinding:
    """Result of evaluating one dependency against the project's outbound license."""

    dependency: DependencyRecord
    outbound_license: str
    status: ConflictSeverity
    reason: str
    matched_licenses: tuple[str, ...] = ()
    categories: tuple[LicenseCategory, ...] = ()
    rule_applied: str = ""

    @property
    def is_conflict(self) -> bool:
        return self.status == ConflictSeverity.CONFLICT

    @property
    def is_warning(self) -> bool:
        return self.status == ConflictSeverity.WARN

    @property
    def is_unknown(self) -> bool:
        return (
            self.dependency.spdx_expression in ("", "UNKNOWN", "NOASSERTION")
            or LicenseCategory.UNKNOWN in self.categories
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "dependency": self.dependency.to_dict(),
            "outbound_license": self.outbound_license,
            "status": self.status.value,
            "reason": self.reason,
            "matched_licenses": list(self.matched_licenses),
            "categories": [c.value for c in self.categories],
            "rule_applied": self.rule_applied,
        }


@dataclass
class ScanResult:
    """Aggregated result of scanning a local repository or manifest."""

    root_path: str
    outbound_license: str
    outbound_source: str = ""
    dependencies: list[DependencyRecord] = field(default_factory=list)
    findings: list[CompatibilityFinding] = field(default_factory=list)
    scanned_files: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def conflicts(self) -> list[CompatibilityFinding]:
        return [f for f in self.findings if f.status == ConflictSeverity.CONFLICT]

    @property
    def warnings(self) -> list[CompatibilityFinding]:
        return [f for f in self.findings if f.status == ConflictSeverity.WARN]

    @property
    def compatible(self) -> list[CompatibilityFinding]:
        return [f for f in self.findings if f.status == ConflictSeverity.OK]

    @property
    def unknown_findings(self) -> list[CompatibilityFinding]:
        return [f for f in self.findings if f.is_unknown]

    @property
    def has_conflicts(self) -> bool:
        return bool(self.conflicts)

    @property
    def has_warnings(self) -> bool:
        return bool(self.warnings)

    @property
    def has_unknown(self) -> bool:
        return bool(self.unknown_findings)

    def summary_counts(self) -> dict[str, int]:
        return {
            "total": len(self.findings),
            "ok": len(self.compatible),
            "warn": len(self.warnings),
            "conflict": len(self.conflicts),
            "unknown": len(self.unknown_findings),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_path": self.root_path,
            "outbound_license": self.outbound_license,
            "outbound_source": self.outbound_source,
            "summary": self.summary_counts(),
            "scanned_files": list(self.scanned_files),
            "errors": list(self.errors),
            "findings": [f.to_dict() for f in self.findings],
        }
