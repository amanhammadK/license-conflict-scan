"""SPDX license catalog, normalization, and expression AST parser."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import LicenseCategory


@dataclass(frozen=True)
class LicenseInfo:
    """Metadata describing a canonical SPDX license identifier."""

    spdx_id: str
    name: str
    category: LicenseCategory
    osi_approved: bool = True


# Canonical SPDX identifiers and compliance categories.
LICENSE_CATALOG: dict[str, LicenseInfo] = {
    # Public domain / ultra-permissive
    "0BSD": LicenseInfo("0BSD", "BSD Zero Clause License", LicenseCategory.PUBLIC_DOMAIN),
    "CC0-1.0": LicenseInfo(
        "CC0-1.0",
        "Creative Commons Zero v1.0 Universal",
        LicenseCategory.PUBLIC_DOMAIN,
        osi_approved=False,
    ),
    "MIT-0": LicenseInfo("MIT-0", "MIT No Attribution", LicenseCategory.PUBLIC_DOMAIN),
    "Unlicense": LicenseInfo("Unlicense", "The Unlicense", LicenseCategory.PUBLIC_DOMAIN),
    # Permissive
    "MIT": LicenseInfo("MIT", "MIT License", LicenseCategory.PERMISSIVE),
    "Apache-2.0": LicenseInfo("Apache-2.0", "Apache License 2.0", LicenseCategory.PERMISSIVE),
    "BSD-2-Clause": LicenseInfo(
        "BSD-2-Clause", 'BSD 2-Clause "Simplified" License', LicenseCategory.PERMISSIVE
    ),
    "BSD-3-Clause": LicenseInfo(
        "BSD-3-Clause", 'BSD 3-Clause "New" or "Revised" License', LicenseCategory.PERMISSIVE
    ),
    "ISC": LicenseInfo("ISC", "ISC License", LicenseCategory.PERMISSIVE),
    "Zlib": LicenseInfo("Zlib", "zlib License", LicenseCategory.PERMISSIVE),
    "PSF-2.0": LicenseInfo(
        "PSF-2.0", "Python Software Foundation License 2.0", LicenseCategory.PERMISSIVE
    ),
    "BSL-1.0": LicenseInfo("BSL-1.0", "Boost Software License 1.0", LicenseCategory.PERMISSIVE),
    "BlueOak-1.0.0": LicenseInfo(
        "BlueOak-1.0.0", "Blue Oak Model License 1.0.0", LicenseCategory.PERMISSIVE
    ),
    "WTFPL": LicenseInfo(
        "WTFPL",
        "Do What The F*ck You Want To Public License",
        LicenseCategory.PUBLIC_DOMAIN,
        osi_approved=False,
    ),
    # Weak copyleft
    "MPL-2.0": LicenseInfo("MPL-2.0", "Mozilla Public License 2.0", LicenseCategory.WEAK_COPYLEFT),
    "LGPL-2.1": LicenseInfo(
        "LGPL-2.1",
        "GNU Lesser General Public License v2.1",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "LGPL-2.1-only": LicenseInfo(
        "LGPL-2.1-only",
        "GNU Lesser General Public License v2.1 only",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "LGPL-2.1-or-later": LicenseInfo(
        "LGPL-2.1-or-later",
        "GNU Lesser General Public License v2.1 or later",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "LGPL-3.0": LicenseInfo(
        "LGPL-3.0",
        "GNU Lesser General Public License v3.0",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "LGPL-3.0-only": LicenseInfo(
        "LGPL-3.0-only",
        "GNU Lesser General Public License v3.0 only",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "LGPL-3.0-or-later": LicenseInfo(
        "LGPL-3.0-or-later",
        "GNU Lesser General Public License v3.0 or later",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    "EPL-2.0": LicenseInfo("EPL-2.0", "Eclipse Public License 2.0", LicenseCategory.WEAK_COPYLEFT),
    "CDDL-1.0": LicenseInfo(
        "CDDL-1.0",
        "Common Development and Distribution License 1.0",
        LicenseCategory.WEAK_COPYLEFT,
    ),
    # Strong copyleft
    "GPL-2.0": LicenseInfo(
        "GPL-2.0", "GNU General Public License v2.0", LicenseCategory.STRONG_COPYLEFT
    ),
    "GPL-2.0-only": LicenseInfo(
        "GPL-2.0-only", "GNU General Public License v2.0 only", LicenseCategory.STRONG_COPYLEFT
    ),
    "GPL-2.0-or-later": LicenseInfo(
        "GPL-2.0-or-later",
        "GNU General Public License v2.0 or later",
        LicenseCategory.STRONG_COPYLEFT,
    ),
    "GPL-3.0": LicenseInfo(
        "GPL-3.0", "GNU General Public License v3.0", LicenseCategory.STRONG_COPYLEFT
    ),
    "GPL-3.0-only": LicenseInfo(
        "GPL-3.0-only", "GNU General Public License v3.0 only", LicenseCategory.STRONG_COPYLEFT
    ),
    "GPL-3.0-or-later": LicenseInfo(
        "GPL-3.0-or-later",
        "GNU General Public License v3.0 or later",
        LicenseCategory.STRONG_COPYLEFT,
    ),
    # Network / source-available copyleft
    "AGPL-3.0": LicenseInfo(
        "AGPL-3.0", "GNU Affero General Public License v3.0", LicenseCategory.NETWORK_COPYLEFT
    ),
    "AGPL-3.0-only": LicenseInfo(
        "AGPL-3.0-only",
        "GNU Affero General Public License v3.0 only",
        LicenseCategory.NETWORK_COPYLEFT,
    ),
    "AGPL-3.0-or-later": LicenseInfo(
        "AGPL-3.0-or-later",
        "GNU Affero General Public License v3.0 or later",
        LicenseCategory.NETWORK_COPYLEFT,
    ),
    "SSPL-1.0": LicenseInfo(
        "SSPL-1.0",
        "Server Side Public License v1",
        LicenseCategory.NETWORK_COPYLEFT,
        osi_approved=False,
    ),
    # Proprietary / unlicensed
    "UNLICENSED": LicenseInfo(
        "UNLICENSED", "Unlicensed / All Rights Reserved", LicenseCategory.PROPRIETARY, False
    ),
    "PROPRIETARY": LicenseInfo(
        "PROPRIETARY", "Proprietary / Commercial License", LicenseCategory.PROPRIETARY, False
    ),
    "UNKNOWN": LicenseInfo("UNKNOWN", "Unknown or Missing License", LicenseCategory.UNKNOWN, False),
}

# Exact lower-case alias lookup for fast canonical normalization.
_EXACT_ALIASES: dict[str, str] = {
    # MIT
    "mit": "MIT",
    "mit license": "MIT",
    "the mit license": "MIT",
    "the mit license (mit)": "MIT",
    "expat": "MIT",
    "expat license": "MIT",
    "mit-0": "MIT-0",
    "mit no attribution": "MIT-0",
    # Apache
    "apache": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache-2": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache software license 2.0": "Apache-2.0",
    "asl 2": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "asl-2.0": "Apache-2.0",
    # BSD
    "bsd": "BSD-3-Clause",
    "bsd license": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd-3-clause license": "BSD-3-Clause",
    "3-clause bsd": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "new bsd": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "revised bsd": "BSD-3-Clause",
    "modified bsd": "BSD-3-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd-2": "BSD-2-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "bsd 2-clause license": "BSD-2-Clause",
    "2-clause bsd": "BSD-2-Clause",
    "simplified bsd": "BSD-2-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "freebsd": "BSD-2-Clause",
    "0bsd": "0BSD",
    "bsd-0-clause": "0BSD",
    "bsd zero clause": "0BSD",
    # Other permissive / public domain
    "isc": "ISC",
    "isc license": "ISC",
    "isc license (iscl)": "ISC",
    "zlib": "Zlib",
    "zlib license": "Zlib",
    "psf": "PSF-2.0",
    "psf-2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "python software foundation license 2.0": "PSF-2.0",
    "bsl-1.0": "BSL-1.0",
    "boost software license 1.0": "BSL-1.0",
    "unlicense": "Unlicense",
    "the unlicense": "Unlicense",
    "public domain": "Unlicense",
    "cc0": "CC0-1.0",
    "cc0 1.0": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "wtfpl": "WTFPL",
    "blueoak-1.0.0": "BlueOak-1.0.0",
    # Weak copyleft
    "mpl": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl-2.0": "MPL-2.0",
    "mpl2": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "epl-2.0": "EPL-2.0",
    "eclipse public license 2.0": "EPL-2.0",
    "cddl-1.0": "CDDL-1.0",
    "lgpl": "LGPL-3.0",
    "lgplv3": "LGPL-3.0",
    "lgpl-3": "LGPL-3.0",
    "lgpl-3.0": "LGPL-3.0",
    "lgpl 3.0": "LGPL-3.0",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "lgpl-3.0+": "LGPL-3.0-or-later",
    "lgplv3+": "LGPL-3.0-or-later",
    "gnu lesser general public license v3": "LGPL-3.0",
    "gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "gnu lesser general public license v3 or later (lgplv3+)": "LGPL-3.0-or-later",
    "lgplv2": "LGPL-2.1",
    "lgplv2.1": "LGPL-2.1",
    "lgpl-2.1": "LGPL-2.1",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgpl-2.1+": "LGPL-2.1-or-later",
    "gnu lesser general public license v2 (lgplv2)": "LGPL-2.1",
    "gnu lesser general public license v2 or later (lgplv2+)": "LGPL-2.1-or-later",
    # Strong copyleft
    "gpl": "GPL-3.0",
    "gplv3": "GPL-3.0",
    "gpl-3": "GPL-3.0",
    "gpl-3.0": "GPL-3.0",
    "gpl 3.0": "GPL-3.0",
    "gplv3+": "GPL-3.0-or-later",
    "gpl-3.0+": "GPL-3.0-or-later",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gnu general public license v3": "GPL-3.0",
    "gnu general public license v3 (gplv3)": "GPL-3.0",
    "gnu general public license v3.0": "GPL-3.0",
    "gnu general public license v3 or later (gplv3+)": "GPL-3.0-or-later",
    "gplv2": "GPL-2.0",
    "gpl-2": "GPL-2.0",
    "gpl-2.0": "GPL-2.0",
    "gpl 2.0": "GPL-2.0",
    "gplv2+": "GPL-2.0-or-later",
    "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gnu general public license v2": "GPL-2.0",
    "gnu general public license v2 (gplv2)": "GPL-2.0",
    "gnu general public license v2 or later (gplv2+)": "GPL-2.0-or-later",
    # Network copyleft
    "agpl": "AGPL-3.0",
    "agplv3": "AGPL-3.0",
    "agpl-3": "AGPL-3.0",
    "agpl-3.0": "AGPL-3.0",
    "agpl 3.0": "AGPL-3.0",
    "agplv3+": "AGPL-3.0-or-later",
    "agpl-3.0+": "AGPL-3.0-or-later",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0",
    "gnu affero general public license v3 (agplv3)": "AGPL-3.0",
    "gnu affero general public license v3 or later (agplv3+)": "AGPL-3.0-or-later",
    "sspl": "SSPL-1.0",
    "sspl-1.0": "SSPL-1.0",
    "server side public license": "SSPL-1.0",
    # Proprietary / missing
    "unlicensed": "UNLICENSED",
    "proprietary": "PROPRIETARY",
    "commercial": "PROPRIETARY",
    "other/proprietary license": "PROPRIETARY",
    "all rights reserved": "UNLICENSED",
    "none": "UNKNOWN",
    "noassertion": "UNKNOWN",
    "unknown": "UNKNOWN",
}

# Build case-insensitive canonical ID lookup from catalog.
_CANONICAL_BY_LOWER: dict[str, str] = {k.lower(): k for k in LICENSE_CATALOG}

# Trove classifier mappings (PyPI standard classifiers).
_CLASSIFIER_MAP: dict[str, str] = {
    "license :: osi approved :: mit license": "MIT",
    "license :: osi approved :: apache software license": "Apache-2.0",
    "license :: osi approved :: bsd license": "BSD-3-Clause",
    "license :: osi approved :: isc license (iscl)": "ISC",
    "license :: osi approved :: zlib/libpng license": "Zlib",
    "license :: osi approved :: python software foundation license": "PSF-2.0",
    "license :: osi approved :: boost software license 1.0 (bsl-1.0)": "BSL-1.0",
    "license :: osi approved :: the unlicense (unlicense)": "Unlicense",
    "license :: osi approved :: mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "license :: osi approved :: eclipse public license 2.0 (epl-2.0)": "EPL-2.0",
    "license :: osi approved :: gnu lesser general public license v2 (lgplv2)": "LGPL-2.1",
    "license :: osi approved :: gnu lesser general public license v2 or later (lgplv2+)": (
        "LGPL-2.1-or-later"
    ),
    "license :: osi approved :: gnu lesser general public license v3 (lgplv3)": "LGPL-3.0",
    "license :: osi approved :: gnu lesser general public license v3 or later (lgplv3+)": (
        "LGPL-3.0-or-later"
    ),
    "license :: osi approved :: gnu general public license v2 (gplv2)": "GPL-2.0",
    "license :: osi approved :: gnu general public license v2 or later (gplv2+)": (
        "GPL-2.0-or-later"
    ),
    "license :: osi approved :: gnu general public license v3 (gplv3)": "GPL-3.0",
    "license :: osi approved :: gnu general public license v3 or later (gplv3+)": (
        "GPL-3.0-or-later"
    ),
    "license :: osi approved :: gnu affero general public license v3": "AGPL-3.0",
    "license :: osi approved :: gnu affero general public license v3 or later (agplv3+)": (
        "AGPL-3.0-or-later"
    ),
    "license :: other/proprietary license": "PROPRIETARY",
    "license :: public domain": "Unlicense",
    "license :: cc0 1.0 universal (cc0 1.0) public domain dedication": "CC0-1.0",
}


# --- SPDX Expression AST ---


class SpdxNode:
    """Base class for parsed SPDX expression tree nodes."""

    def render(self) -> str:
        raise NotImplementedError

    def identifiers(self) -> tuple[str, ...]:
        raise NotImplementedError


@dataclass(frozen=True)
class SpdxLicenseNode(SpdxNode):
    spdx_id: str

    def render(self) -> str:
        return self.spdx_id

    def identifiers(self) -> tuple[str, ...]:
        return (self.spdx_id,)


@dataclass(frozen=True)
class SpdxWithNode(SpdxNode):
    license_id: str
    exception_id: str

    def render(self) -> str:
        return f"{self.license_id} WITH {self.exception_id}"

    def identifiers(self) -> tuple[str, ...]:
        return (self.license_id,)


@dataclass(frozen=True)
class SpdxAndNode(SpdxNode):
    left: SpdxNode
    right: SpdxNode

    def render(self) -> str:
        left_s = (
            f"({self.left.render()})" if isinstance(self.left, SpdxOrNode) else self.left.render()
        )
        right_s = (
            f"({self.right.render()})"
            if isinstance(self.right, SpdxOrNode)
            else self.right.render()
        )
        return f"{left_s} AND {right_s}"

    def identifiers(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.left.identifiers(), *self.right.identifiers())))


@dataclass(frozen=True)
class SpdxOrNode(SpdxNode):
    left: SpdxNode
    right: SpdxNode

    def render(self) -> str:
        return f"{self.left.render()} OR {self.right.render()}"

    def identifiers(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((*self.left.identifiers(), *self.right.identifiers())))


def get_license_info(spdx_id: str) -> LicenseInfo:
    """Return catalog metadata for a canonical SPDX ID, or an UNKNOWN entry."""
    canonical = normalize_single_license(spdx_id)
    if canonical in LICENSE_CATALOG:
        return LICENSE_CATALOG[canonical]
    return LicenseInfo(canonical, canonical, LicenseCategory.UNKNOWN, osi_approved=False)


def normalize_classifier(classifier: str) -> str | None:
    """Convert a PyPI Trove License classifier into a canonical SPDX identifier."""
    cleaned = " ".join(classifier.strip().split()).lower()
    if cleaned in _CLASSIFIER_MAP:
        return _CLASSIFIER_MAP[cleaned]
    if cleaned.startswith("license ::"):
        tail = cleaned.split("::")[-1].strip()
        if tail in _EXACT_ALIASES:
            return _EXACT_ALIASES[tail]
    return None


def normalize_classifiers(classifiers: list[str]) -> str:
    """Normalize a list of PyPI Trove classifiers to an SPDX expression."""
    found: list[str] = []
    for clf in classifiers:
        norm = normalize_classifier(clf)
        if norm and norm not in found:
            found.append(norm)
    if not found:
        return "UNKNOWN"
    if len(found) == 1:
        return found[0]
    return " OR ".join(found)


def normalize_single_license(raw: str) -> str:
    """Normalize a single non-compound license label to a canonical SPDX ID."""
    text = " ".join(raw.strip().split())
    while text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    if not text:
        return "UNKNOWN"

    low = text.lower()
    if low.startswith("license ::"):
        mapped = normalize_classifier(text)
        return mapped or "UNKNOWN"

    if low.startswith("see license in ") or low.startswith("file "):
        return "UNKNOWN"

    if low in _EXACT_ALIASES:
        return _EXACT_ALIASES[low]

    if low in _CANONICAL_BY_LOWER:
        return _CANONICAL_BY_LOWER[low]

    # Heuristic pattern matching for slightly irregular free-text headers.
    if "affero" in low or "agpl" in low:
        if "or later" in low or "+" in low:
            return "AGPL-3.0-or-later"
        if "only" in low:
            return "AGPL-3.0-only"
        return "AGPL-3.0"
    if "lesser general public" in low or "lgpl" in low:
        if "2.1" in low or "v2" in low:
            return "LGPL-2.1-or-later" if ("or later" in low or "+" in low) else "LGPL-2.1"
        if "or later" in low or "+" in low:
            return "LGPL-3.0-or-later"
        if "only" in low:
            return "LGPL-3.0-only"
        return "LGPL-3.0"
    if "general public license" in low or re.search(r"\bgpl\b", low):
        if "2" in low and "3" not in low:
            if "or later" in low or "+" in low:
                return "GPL-2.0-or-later"
            if "only" in low:
                return "GPL-2.0-only"
            return "GPL-2.0"
        if "or later" in low or "+" in low:
            return "GPL-3.0-or-later"
        if "only" in low:
            return "GPL-3.0-only"
        return "GPL-3.0"
    if "mozilla public license" in low or "mpl" in low:
        return "MPL-2.0"
    if "apache" in low and ("2" in low or "software license" in low):
        return "Apache-2.0"
    if "bsd" in low:
        if "0" in low or "zero" in low:
            return "0BSD"
        if "2" in low or "simplified" in low or "freebsd" in low:
            return "BSD-2-Clause"
        return "BSD-3-Clause"
    if re.search(r"\bmit\b", low):
        return "MIT-0" if "no attribution" in low else "MIT"
    if "unlicensed" in low or "all rights reserved" in low:
        return "UNLICENSED"
    if "proprietary" in low or "commercial" in low:
        return "PROPRIETARY"
    if "server side public license" in low or "sspl" in low:
        return "SSPL-1.0"

    # Preserve valid-looking SPDX token if unknown to catalog (e.g. LicenseRef-Custom)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+\-]{1,60}", text):
        return text
    return "UNKNOWN"


def detect_license_from_text(license_text: str) -> str:
    """Heuristically identify an SPDX license ID from the body of a LICENSE file."""
    sample = " ".join(license_text[:4000].lower().split())
    if not sample:
        return "UNKNOWN"
    if "gnu affero general public license" in sample:
        return "AGPL-3.0"
    if "gnu lesser general public license" in sample:
        return "LGPL-2.1" if "version 2.1" in sample else "LGPL-3.0"
    if "gnu general public license" in sample:
        if "version 2," in sample or "version 2 " in sample:
            return "GPL-2.0"
        return "GPL-3.0"
    if "mozilla public license version 2.0" in sample or "mozilla public license, v. 2.0" in sample:
        return "MPL-2.0"
    if "apache license" in sample and "version 2.0" in sample:
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in sample and "without restriction" in sample:
        return "MIT"
    if "redistribution and use in source and binary forms" in sample:
        if "neither the name of" in sample or "names of its contributors" in sample:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "permission to use, copy, modify, and/or distribute this software" in sample:
        return "ISC"
    if "this is free and unencumbered software released into the public domain" in sample:
        return "Unlicense"
    if "server side public license" in sample:
        return "SSPL-1.0"
    if "all rights reserved" in sample and "permission is hereby granted" not in sample:
        return "UNLICENSED"
    return "UNKNOWN"


def _preprocess_expression(raw: str) -> str:
    """Clean common non-standard separators (`/` or `;` or `,`) in license expressions."""
    text = raw.strip()
    if not text:
        return ""
    # Single Trove classifier should not be split.
    if text.lower().startswith("license ::"):
        return text
    # If already an exact alias (e.g., "Other/Proprietary License" or "Apache License, Version 2.0")
    if " ".join(text.split()).lower() in _EXACT_ALIASES:
        return text
    # Normalize `MIT / Apache-2.0` -> `MIT OR Apache-2.0`
    if re.search(r"\s+/\s+", text):
        text = re.sub(r"\s+/\s+", " OR ", text)
    # Normalize `MIT/Apache-2.0` (only when not Other/Proprietary or zlib/libpng)
    elif "/" in text and "proprietary" not in text.lower() and "libpng" not in text.lower():
        parts = [p.strip() for p in text.split("/") if p.strip()]
        if len(parts) >= 2 and all(normalize_single_license(p) != "UNKNOWN" for p in parts):
            text = " OR ".join(parts)
    # Normalize `MIT; BSD-3-Clause` -> `MIT AND BSD-3-Clause`
    if ";" in text:
        parts = [p.strip() for p in text.split(";") if p.strip()]
        if len(parts) >= 2:
            text = " AND ".join(parts)
    return text


def _tokenize_spdx(expr: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    n = len(expr)
    while pos < n:
        if expr[pos].isspace():
            pos += 1
            continue
        if expr[pos] in ("(", ")"):
            tokens.append(expr[pos])
            pos += 1
            continue
        # Match keywords AND / OR / WITH as standalone operators (case-insensitive)
        kw_match = re.match(r"(AND|OR|WITH)(?=\s|\(|$)", expr[pos:], re.IGNORECASE)
        if kw_match:
            tokens.append(kw_match.group(1).upper())
            pos += kw_match.end()
            continue
        # Otherwise consume until next parenthesis or standalone operator
        start = pos
        while pos < n:
            if expr[pos] in ("(", ")"):
                break
            if expr[pos].isspace():
                ahead = expr[pos:].lstrip()
                if re.match(r"(AND|OR|WITH)(?=\s|\(|$)", ahead, re.IGNORECASE):
                    break
            pos += 1
        chunk = expr[start:pos].strip()
        if chunk:
            tokens.append(chunk)
    return tokens


class _SpdxParser:
    """Recursive-descent parser for SPDX expressions: OR < AND < WITH < atom."""

    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> SpdxNode:
        if not self.tokens:
            return SpdxLicenseNode("UNKNOWN")
        node = self._parse_or()
        return node

    def _parse_or(self) -> SpdxNode:
        left = self._parse_and()
        while self.peek() == "OR":
            self.consume()
            right = self._parse_and()
            left = SpdxOrNode(left, right)
        return left

    def _parse_and(self) -> SpdxNode:
        left = self._parse_with()
        while self.peek() == "AND":
            self.consume()
            right = self._parse_with()
            left = SpdxAndNode(left, right)
        return left

    def _parse_with(self) -> SpdxNode:
        node = self._parse_primary()
        if self.peek() == "WITH" and isinstance(node, SpdxLicenseNode):
            self.consume()
            exc = self.consume() if self.peek() is not None else ""
            return SpdxWithNode(node.spdx_id, exc)
        return node

    def _parse_primary(self) -> SpdxNode:
        tok = self.peek()
        if tok is None:
            return SpdxLicenseNode("UNKNOWN")
        if tok == "(":
            self.consume()
            inner = self._parse_or()
            if self.peek() == ")":
                self.consume()
            return inner
        if tok in ("AND", "OR", "WITH", ")"):
            self.consume()
            return SpdxLicenseNode("UNKNOWN")
        raw = self.consume()
        return SpdxLicenseNode(normalize_single_license(raw))


def parse_spdx_expression(raw: str) -> SpdxNode:
    """Parse a raw license string or SPDX expression into an AST."""
    if not raw or not raw.strip():
        return SpdxLicenseNode("UNKNOWN")
    # Multi-line full license texts passed directly in legacy Metadata fields
    if "\n" in raw.strip() and len(raw.strip()) > 120:
        return SpdxLicenseNode(detect_license_from_text(raw))
    cleaned = _preprocess_expression(raw)
    if not cleaned:
        return SpdxLicenseNode("UNKNOWN")
    # If the whole expression is a single known alias (e.g. contains words like "or later")
    low = " ".join(cleaned.split()).lower()
    if low in _EXACT_ALIASES:
        return SpdxLicenseNode(_EXACT_ALIASES[low])
    if low.startswith("license ::"):
        return SpdxLicenseNode(normalize_single_license(cleaned))
    # Avoid breaking "v3 or later" into boolean OR operator
    protected = re.sub(r"\bor\s+later\b", "or_later", cleaned, flags=re.IGNORECASE)
    tokens = _tokenize_spdx(protected)
    restored = [t.replace("or_later", "or later") for t in tokens]
    return _SpdxParser(restored).parse()


def normalize_spdx_expression(raw: str) -> str:
    """Normalize a raw license string or expression into canonical SPDX syntax."""
    return parse_spdx_expression(raw).render()
