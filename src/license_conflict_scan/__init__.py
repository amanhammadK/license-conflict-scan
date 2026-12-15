"""SPDX dependency license scanner and compatibility matrix gate."""

from __future__ import annotations

from .matrix import (
    MATRIX_INBOUND_LICENSES,
    MATRIX_OUTBOUND_LICENSES,
    PairEvaluation,
    PolicyConfig,
    build_compatibility_matrix,
    evaluate_dependency,
    evaluate_license_pair,
)
from .models import (
    CompatibilityFinding,
    ConflictSeverity,
    DependencyRecord,
    LicenseCategory,
    ScanResult,
)
from .notices import render_third_party_notices, write_third_party_notices
from .scanner import ScanOptions, scan_path
from .spdx import (
    LICENSE_CATALOG,
    detect_license_from_text,
    get_license_info,
    normalize_classifiers,
    normalize_single_license,
    normalize_spdx_expression,
    parse_spdx_expression,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "LICENSE_CATALOG",
    "MATRIX_INBOUND_LICENSES",
    "MATRIX_OUTBOUND_LICENSES",
    "CompatibilityFinding",
    "ConflictSeverity",
    "DependencyRecord",
    "LicenseCategory",
    "PairEvaluation",
    "PolicyConfig",
    "ScanOptions",
    "ScanResult",
    "build_compatibility_matrix",
    "detect_license_from_text",
    "evaluate_dependency",
    "evaluate_license_pair",
    "get_license_info",
    "normalize_classifiers",
    "normalize_single_license",
    "normalize_spdx_expression",
    "parse_spdx_expression",
    "render_third_party_notices",
    "scan_path",
    "write_third_party_notices",
]
