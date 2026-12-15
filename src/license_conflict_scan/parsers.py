"""Parsers for pyproject.toml, requirements, package.json, lockfiles, wheels, and SBOM JSON."""

from __future__ import annotations

import email.parser
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import DependencyRecord
from .spdx import (
    detect_license_from_text,
    normalize_classifiers,
    normalize_spdx_expression,
)
from .toml_compat import loads as load_toml


@dataclass
class ParsedManifest:
    """Output of parsing a single manifest, lockfile, wheel metadata, or SBOM."""

    source_file: str
    outbound_license: str = ""
    dependencies: list[DependencyRecord] = field(default_factory=list)


_PEP508_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*([^;#@]*?)(?:\s*@\s*[^;#]+)?\s*(?:;.*)?$"
)


def canonical_pkg_name(name: str) -> str:
    """Normalize a Python/JS package name for lookup matching (PEP 503 style)."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _parse_pep508_requirement(req: str) -> tuple[str, str]:
    """Return (package_name, version_spec) from a PEP 508 requirement string."""
    cleaned = req.strip()
    if not cleaned:
        return "", ""
    match = _PEP508_RE.match(cleaned)
    if not match:
        return "", ""
    name = match.group(1).strip()
    spec = " ".join(match.group(2).strip().split())
    return name, spec


def _extract_copyright_line(text: str) -> str:
    """Extract the first Copyright line from a license or notice text, if present."""
    for line in text.splitlines()[:30]:
        stripped = line.strip()
        if re.search(r"\bcopyright\b", stripped, re.IGNORECASE):
            return stripped[:200]
    return ""


def _read_license_file_hint(path: Path) -> tuple[str, str, str]:
    """Read a LICENSE file and return (spdx_id, copyright_line, snippet)."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "UNKNOWN", "", ""
    spdx_id = detect_license_from_text(content)
    copyright_line = _extract_copyright_line(content)
    snippet = "\n".join(content.splitlines()[:12]).strip()
    return spdx_id, copyright_line, snippet


def detect_repo_license_file(directory: Path) -> tuple[str, str]:
    """Look for a root LICENSE/COPYING file and infer its SPDX identifier."""
    candidates = (
        "LICENSE",
        "LICENSE.txt",
        "LICENSE.md",
        "LICENCE",
        "LICENCE.txt",
        "COPYING",
        "COPYING.txt",
    )
    for name in candidates:
        candidate = directory / name
        if candidate.is_file():
            spdx_id, _, _ = _read_license_file_hint(candidate)
            if spdx_id != "UNKNOWN":
                return spdx_id, str(candidate)
    return "", ""


# --- pyproject.toml ---


def parse_pyproject_toml(path: Path, include_dev: bool = False) -> ParsedManifest:
    """Parse a PEP 621 or Poetry ``pyproject.toml`` file."""
    data = load_toml(path.read_text(encoding="utf-8", errors="replace"))
    outbound = ""
    deps: list[DependencyRecord] = []

    project = data.get("project")
    if isinstance(project, dict):
        outbound = _extract_pyproject_license(project, path.parent)
        raw_deps = project.get("dependencies", [])
        if isinstance(raw_deps, list):
            for entry in raw_deps:
                if isinstance(entry, str):
                    name, ver = _parse_pep508_requirement(entry)
                    if name:
                        deps.append(
                            DependencyRecord(
                                name=name,
                                version=ver,
                                raw_license="",
                                spdx_expression="UNKNOWN",
                                source_file=str(path),
                                ecosystem="python",
                                is_dev=False,
                            )
                        )
        opt_deps = project.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for group, entries in opt_deps.items():
                is_dev_group = any(
                    kw in group.lower() for kw in ("dev", "test", "lint", "doc", "type", "check")
                )
                if is_dev_group and not include_dev:
                    continue
                if isinstance(entries, list):
                    for entry in entries:
                        if isinstance(entry, str):
                            name, ver = _parse_pep508_requirement(entry)
                            if name:
                                deps.append(
                                    DependencyRecord(
                                        name=name,
                                        version=ver,
                                        raw_license="",
                                        spdx_expression="UNKNOWN",
                                        source_file=str(path),
                                        ecosystem="python",
                                        is_dev=is_dev_group,
                                    )
                                )

    tool = data.get("tool")
    if isinstance(tool, dict) and isinstance(tool.get("poetry"), dict):
        poetry = tool["poetry"]
        if not outbound and isinstance(poetry.get("license"), str):
            outbound = normalize_spdx_expression(poetry["license"])
        poetry_deps = poetry.get("dependencies", {})
        if isinstance(poetry_deps, dict):
            for pkg_name, spec in poetry_deps.items():
                if pkg_name.lower() == "python":
                    continue
                ver = spec if isinstance(spec, str) else str(spec.get("version", ""))
                deps.append(
                    DependencyRecord(
                        name=pkg_name,
                        version=ver,
                        raw_license="",
                        spdx_expression="UNKNOWN",
                        source_file=str(path),
                        ecosystem="python",
                        is_dev=False,
                    )
                )
        if include_dev:
            dev_tables: list[dict[str, Any]] = []
            if isinstance(poetry.get("dev-dependencies"), dict):
                dev_tables.append(poetry["dev-dependencies"])
            groups = poetry.get("group", {})
            if isinstance(groups, dict):
                for grp_val in groups.values():
                    if isinstance(grp_val, dict) and isinstance(grp_val.get("dependencies"), dict):
                        dev_tables.append(grp_val["dependencies"])
            for table in dev_tables:
                for pkg_name, spec in table.items():
                    if pkg_name.lower() == "python":
                        continue
                    ver = spec if isinstance(spec, str) else str(spec.get("version", ""))
                    deps.append(
                        DependencyRecord(
                            name=pkg_name,
                            version=ver,
                            raw_license="",
                            spdx_expression="UNKNOWN",
                            source_file=str(path),
                            ecosystem="python",
                            is_dev=True,
                        )
                    )

    return ParsedManifest(source_file=str(path), outbound_license=outbound, dependencies=deps)


def _extract_pyproject_license(project: dict[str, Any], base_dir: Path) -> str:
    lic = project.get("license")
    if isinstance(lic, str) and lic.strip():
        norm = normalize_spdx_expression(lic)
        if norm != "UNKNOWN":
            return norm
    elif isinstance(lic, dict):
        if isinstance(lic.get("text"), str) and lic["text"].strip():
            norm = normalize_spdx_expression(lic["text"])
            if norm != "UNKNOWN":
                return norm
        if isinstance(lic.get("file"), str) and lic["file"].strip():
            lic_path = base_dir / lic["file"].strip()
            if lic_path.is_file():
                spdx_id, _, _ = _read_license_file_hint(lic_path)
                if spdx_id != "UNKNOWN":
                    return spdx_id

    classifiers = project.get("classifiers", [])
    if isinstance(classifiers, list):
        norm = normalize_classifiers([c for c in classifiers if isinstance(c, str)])
        if norm != "UNKNOWN":
            return norm
    return ""


# --- requirements.txt ---


_INLINE_LICENSE_RE = re.compile(r"#\s*license\s*:\s*(.+)$", re.IGNORECASE)


def parse_requirements_txt(path: Path, include_dev: bool = False) -> ParsedManifest:
    """Parse a pip ``requirements*.txt`` file."""
    fname = path.name.lower()
    is_dev = any(kw in fname for kw in ("dev", "test", "lint", "doc"))
    if is_dev and not include_dev:
        return ParsedManifest(source_file=str(path))

    deps: list[DependencyRecord] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "--")):
            continue

        hint_license = ""
        lic_match = _INLINE_LICENSE_RE.search(line)
        if lic_match:
            hint_license = lic_match.group(1).strip()

        req_part = line.split("#", 1)[0].strip()
        # Strip --hash=... or trailing pip options on the same line
        req_part = re.split(r"\s+--", req_part, maxsplit=1)[0].strip()
        if not req_part:
            continue

        name, ver = _parse_pep508_requirement(req_part)
        if not name:
            continue
        spdx = normalize_spdx_expression(hint_license) if hint_license else "UNKNOWN"
        deps.append(
            DependencyRecord(
                name=name,
                version=ver,
                raw_license=hint_license,
                spdx_expression=spdx,
                source_file=str(path),
                ecosystem="python",
                is_dev=is_dev,
            )
        )

    return ParsedManifest(source_file=str(path), dependencies=deps)


# --- package.json & package-lock.json ---


def _extract_npm_license(pkg_data: dict[str, Any]) -> tuple[str, str]:
    """Return (raw_license, spdx_expression) from a package.json or lockfile entry."""
    lic = pkg_data.get("license")
    if isinstance(lic, str) and lic.strip():
        return lic.strip(), normalize_spdx_expression(lic)
    if isinstance(lic, dict) and isinstance(lic.get("type"), str):
        raw = lic["type"].strip()
        return raw, normalize_spdx_expression(raw)
    licenses = pkg_data.get("licenses")
    if isinstance(licenses, list) and licenses:
        raw_parts: list[str] = []
        for item in licenses:
            if isinstance(item, str) and item.strip():
                raw_parts.append(item.strip())
            elif isinstance(item, dict) and isinstance(item.get("type"), str):
                raw_parts.append(item["type"].strip())
        if raw_parts:
            joined = " OR ".join(raw_parts)
            return joined, normalize_spdx_expression(joined)
    return "", "UNKNOWN"


def _extract_npm_author(pkg_data: dict[str, Any]) -> str:
    author = pkg_data.get("author")
    if isinstance(author, str):
        return author.strip()
    if isinstance(author, dict):
        name = str(author.get("name", "")).strip()
        email_addr = str(author.get("email", "")).strip()
        return f"{name} <{email_addr}>".strip() if email_addr else name
    return ""


def parse_package_json(path: Path, include_dev: bool = False) -> ParsedManifest:
    """Parse a Node.js ``package.json`` file, resolving ``node_modules`` metadata when present."""
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return ParsedManifest(source_file=str(path))

    _, outbound = _extract_npm_license(data)
    if outbound == "UNKNOWN":
        outbound = ""

    deps: list[DependencyRecord] = []
    node_modules = path.parent / "node_modules"

    sections: list[tuple[str, bool]] = [
        ("dependencies", False),
        ("optionalDependencies", False),
    ]
    if include_dev:
        sections.append(("devDependencies", True))

    for section, is_dev in sections:
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for pkg_name, ver_spec in entries.items():
            raw_lic = ""
            spdx = "UNKNOWN"
            homepage = ""
            author = ""
            copyright_notice = ""
            snippet = ""
            version = str(ver_spec)

            nm_pkg_json = node_modules / pkg_name / "package.json"
            if nm_pkg_json.is_file():
                try:
                    nm_data = json.loads(nm_pkg_json.read_text(encoding="utf-8", errors="replace"))
                    if isinstance(nm_data, dict):
                        raw_lic, spdx = _extract_npm_license(nm_data)
                        version = str(nm_data.get("version") or version)
                        homepage = str(nm_data.get("homepage") or "")
                        author = _extract_npm_author(nm_data)
                except (OSError, json.JSONDecodeError):
                    pass
                nm_dir = nm_pkg_json.parent
                for lic_name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE"):
                    lic_file = nm_dir / lic_name
                    if lic_file.is_file():
                        file_spdx, copyright_notice, snippet = _read_license_file_hint(lic_file)
                        if spdx == "UNKNOWN" and file_spdx != "UNKNOWN":
                            spdx = file_spdx
                            raw_lic = raw_lic or file_spdx
                        break

            deps.append(
                DependencyRecord(
                    name=pkg_name,
                    version=version,
                    raw_license=raw_lic,
                    spdx_expression=spdx,
                    source_file=str(path),
                    ecosystem="npm",
                    homepage=homepage,
                    author=author,
                    copyright_notice=copyright_notice,
                    license_text_snippet=snippet,
                    is_dev=is_dev,
                )
            )

    return ParsedManifest(source_file=str(path), outbound_license=outbound, dependencies=deps)


def _npm_name_from_lock_key(key: str) -> str:
    """Extract package name from lockfile v2/v3 path like ``node_modules/@scope/pkg``."""
    marker = "node_modules/"
    idx = key.rfind(marker)
    if idx == -1:
        return key
    return key[idx + len(marker) :]


def parse_package_lock_json(path: Path, include_dev: bool = False) -> ParsedManifest:
    """Parse an npm ``package-lock.json`` (lockfileVersion 1, 2, or 3)."""
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return ParsedManifest(source_file=str(path))

    outbound = ""
    deps: list[DependencyRecord] = []

    packages = data.get("packages")
    if isinstance(packages, dict):
        root_pkg = packages.get("")
        if isinstance(root_pkg, dict):
            _, root_spdx = _extract_npm_license(root_pkg)
            if root_spdx != "UNKNOWN":
                outbound = root_spdx

        for key, meta in packages.items():
            if key == "" or not isinstance(meta, dict):
                continue
            is_dev = bool(meta.get("dev", False))
            if is_dev and not include_dev:
                continue
            pkg_name = str(meta.get("name") or _npm_name_from_lock_key(key)).strip()
            if not pkg_name:
                continue
            raw_lic, spdx = _extract_npm_license(meta)
            deps.append(
                DependencyRecord(
                    name=pkg_name,
                    version=str(meta.get("version") or ""),
                    raw_license=raw_lic,
                    spdx_expression=spdx,
                    source_file=str(path),
                    ecosystem="npm",
                    homepage=str(meta.get("resolved") or ""),
                    is_dev=is_dev,
                )
            )
    else:
        # Lockfile v1 fallback
        _, top_spdx = _extract_npm_license(data)
        if top_spdx != "UNKNOWN":
            outbound = top_spdx

        def _walk_v1(dep_map: dict[str, Any]) -> None:
            for pkg_name, meta in dep_map.items():
                if not isinstance(meta, dict):
                    continue
                is_dev = bool(meta.get("dev", False))
                if not (is_dev and not include_dev):
                    raw_lic, spdx = _extract_npm_license(meta)
                    deps.append(
                        DependencyRecord(
                            name=pkg_name,
                            version=str(meta.get("version") or ""),
                            raw_license=raw_lic,
                            spdx_expression=spdx,
                            source_file=str(path),
                            ecosystem="npm",
                            is_dev=is_dev,
                        )
                    )
                nested = meta.get("dependencies")
                if isinstance(nested, dict):
                    _walk_v1(nested)

        raw_v1 = data.get("dependencies")
        if isinstance(raw_v1, dict):
            _walk_v1(raw_v1)

    return ParsedManifest(source_file=str(path), outbound_license=outbound, dependencies=deps)


# --- Wheel METADATA / .dist-info / .whl ---


def parse_wheel_metadata_text(
    text: str,
    source_file: str,
    license_file_text: str = "",
) -> DependencyRecord | None:
    """Parse RFC 822 wheel ``METADATA`` / ``PKG-INFO`` contents into a DependencyRecord."""
    msg = email.parser.Parser().parsestr(text)
    name = (msg.get("Name") or "").strip()
    if not name:
        return None
    version = (msg.get("Version") or "").strip()
    homepage = (msg.get("Home-page") or "").strip()
    if not homepage or homepage.upper() == "UNKNOWN":
        for proj_url in msg.get_all("Project-URL") or []:
            if "," in proj_url:
                label, url = proj_url.split(",", 1)
                if label.strip().lower() in ("homepage", "source", "repository"):
                    homepage = url.strip()
                    break
    if homepage.upper() == "UNKNOWN":
        homepage = ""

    author = (msg.get("Author") or msg.get("Maintainer") or "").strip()
    if author.upper() == "UNKNOWN":
        author = ""
    if not author:
        author = (msg.get("Author-email") or msg.get("Maintainer-email") or "").strip()

    # Priority: PEP 639 License-Expression -> License header -> Classifiers -> LICENSE file
    lic_expr = (msg.get("License-Expression") or "").strip()
    lic_header = (msg.get("License") or "").strip()
    classifiers = [c.strip() for c in (msg.get_all("Classifier") or []) if c.strip()]

    raw_license = ""
    spdx = "UNKNOWN"

    if lic_expr and lic_expr.upper() != "UNKNOWN":
        raw_license = lic_expr
        spdx = normalize_spdx_expression(lic_expr)

    if spdx == "UNKNOWN" and lic_header and lic_header.upper() != "UNKNOWN":
        raw_license = lic_header if len(lic_header) <= 120 else lic_header.splitlines()[0][:120]
        spdx = normalize_spdx_expression(lic_header)

    if spdx == "UNKNOWN" and classifiers:
        clf_spdx = normalize_classifiers(classifiers)
        if clf_spdx != "UNKNOWN":
            spdx = clf_spdx
            raw_license = raw_license or clf_spdx

    copyright_notice = ""
    snippet = ""
    if license_file_text:
        copyright_notice = _extract_copyright_line(license_file_text)
        snippet = "\n".join(license_file_text.splitlines()[:12]).strip()
        if spdx == "UNKNOWN":
            file_spdx = detect_license_from_text(license_file_text)
            if file_spdx != "UNKNOWN":
                spdx = file_spdx
                raw_license = raw_license or file_spdx

    return DependencyRecord(
        name=name,
        version=version,
        raw_license=raw_license,
        spdx_expression=spdx,
        source_file=source_file,
        ecosystem="python",
        homepage=homepage,
        author=author,
        copyright_notice=copyright_notice,
        license_text_snippet=snippet,
        is_dev=False,
    )


def parse_wheel_metadata_file(path: Path) -> ParsedManifest:
    """Parse an installed ``METADATA`` file (typically inside ``*.dist-info``)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lic_text = ""
    parent = path.parent
    for candidate in (
        parent / "LICENSE",
        parent / "LICENSE.txt",
        parent / "LICENSE.md",
        parent / "COPYING",
    ):
        if candidate.is_file():
            lic_text = candidate.read_text(encoding="utf-8", errors="replace")
            break
    if not lic_text and (parent / "licenses").is_dir():
        for lic_child in sorted((parent / "licenses").iterdir()):
            if lic_child.is_file():
                lic_text = lic_child.read_text(encoding="utf-8", errors="replace")
                break

    record = parse_wheel_metadata_text(text, source_file=str(path), license_file_text=lic_text)
    return ParsedManifest(
        source_file=str(path),
        dependencies=[record] if record is not None else [],
    )


def parse_wheel_archive(path: Path) -> ParsedManifest:
    """Parse ``*.dist-info/METADATA`` directly from a ``.whl`` archive."""
    deps: list[DependencyRecord] = []
    with zipfile.ZipFile(path, "r") as zf:
        names = zf.namelist()
        meta_entries = [n for n in names if n.endswith(".dist-info/METADATA")]
        lic_entries = [
            n
            for n in names
            if ".dist-info/" in n and any(k in n.upper() for k in ("LICENSE", "LICENCE", "COPYING"))
        ]
        lic_text = ""
        if lic_entries:
            lic_text = zf.read(sorted(lic_entries)[0]).decode("utf-8", errors="replace")
        for meta_name in meta_entries:
            meta_text = zf.read(meta_name).decode("utf-8", errors="replace")
            rec = parse_wheel_metadata_text(
                meta_text,
                source_file=f"{path}!{meta_name}",
                license_file_text=lic_text,
            )
            if rec is not None:
                deps.append(rec)
    return ParsedManifest(source_file=str(path), dependencies=deps)


# --- SBOM JSON (CycloneDX and SPDX) ---


def _extract_cyclonedx_licenses(entries: Any) -> tuple[str, str]:
    if not isinstance(entries, list):
        return "", "UNKNOWN"
    parts: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get("expression"), str) and entry["expression"].strip():
            parts.append(entry["expression"].strip())
        elif isinstance(entry.get("license"), dict):
            lic_obj = entry["license"]
            val = lic_obj.get("id") or lic_obj.get("name") or ""
            if isinstance(val, str) and val.strip():
                parts.append(val.strip())
    if not parts:
        return "", "UNKNOWN"
    raw = " AND ".join(parts) if len(parts) > 1 else parts[0]
    return raw, normalize_spdx_expression(raw)


def _ecosystem_from_purl(purl: str) -> str:
    if purl.startswith("pkg:pypi/"):
        return "python"
    if purl.startswith("pkg:npm/"):
        return "npm"
    if purl.startswith("pkg:cargo/"):
        return "rust"
    if purl.startswith("pkg:golang/"):
        return "go"
    if purl.startswith("pkg:maven/"):
        return "java"
    return "sbom"


def is_sbom_json_dict(data: Any) -> bool:
    """Return True if parsed JSON matches CycloneDX or SPDX SBOM structure."""
    if not isinstance(data, dict):
        return False
    if data.get("bomFormat") == "CycloneDX":
        return True
    return bool("spdxVersion" in data and ("packages" in data or "SPDXID" in data))


def parse_sbom_json(path: Path) -> ParsedManifest:
    """Parse a CycloneDX JSON or SPDX JSON SBOM file."""
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        return ParsedManifest(source_file=str(path))

    if data.get("bomFormat") == "CycloneDX":
        return _parse_cyclonedx(path, data)
    if "spdxVersion" in data:
        return _parse_spdx_json(path, data)
    return ParsedManifest(source_file=str(path))


def _parse_cyclonedx(path: Path, data: dict[str, Any]) -> ParsedManifest:
    outbound = ""
    metadata = data.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("component"), dict):
        _, root_spdx = _extract_cyclonedx_licenses(metadata["component"].get("licenses"))
        if root_spdx != "UNKNOWN":
            outbound = root_spdx

    deps: list[DependencyRecord] = []
    components = data.get("components")
    if isinstance(components, list):
        for comp in components:
            if not isinstance(comp, dict):
                continue
            name = str(comp.get("name") or "").strip()
            if not name:
                continue
            raw_lic, spdx = _extract_cyclonedx_licenses(comp.get("licenses"))
            purl = str(comp.get("purl") or "")
            homepage = ""
            for ref in comp.get("externalReferences") or []:
                if isinstance(ref, dict) and ref.get("type") in ("website", "vcs", "distribution"):
                    homepage = str(ref.get("url") or "")
                    if homepage:
                        break
            deps.append(
                DependencyRecord(
                    name=name,
                    version=str(comp.get("version") or ""),
                    raw_license=raw_lic,
                    spdx_expression=spdx,
                    source_file=str(path),
                    ecosystem=_ecosystem_from_purl(purl),
                    homepage=homepage,
                    author=str(comp.get("author") or comp.get("publisher") or ""),
                    copyright_notice=str(comp.get("copyright") or ""),
                    is_dev=(comp.get("scope") == "optional"),
                )
            )
    return ParsedManifest(source_file=str(path), outbound_license=outbound, dependencies=deps)


def _parse_spdx_json(path: Path, data: dict[str, Any]) -> ParsedManifest:
    outbound = ""
    described_ids = set(data.get("documentDescribes") or [])
    deps: list[DependencyRecord] = []

    packages = data.get("packages")
    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = str(pkg.get("name") or "").strip()
            if not name:
                continue
            concluded = str(pkg.get("licenseConcluded") or "").strip()
            declared = str(pkg.get("licenseDeclared") or "").strip()
            raw_lic = ""
            if concluded and concluded.upper() not in ("NOASSERTION", "NONE"):
                raw_lic = concluded
            elif declared and declared.upper() not in ("NOASSERTION", "NONE"):
                raw_lic = declared
            spdx = normalize_spdx_expression(raw_lic) if raw_lic else "UNKNOWN"

            spdx_id = str(pkg.get("SPDXID") or "")
            if spdx_id and spdx_id in described_ids and len(packages) > 1:
                if not outbound and spdx != "UNKNOWN":
                    outbound = spdx
                continue

            copyright_text = str(pkg.get("copyrightText") or "").strip()
            if copyright_text.upper() in ("NOASSERTION", "NONE"):
                copyright_text = ""

            homepage = str(pkg.get("homepage") or "").strip()
            if homepage.upper() in ("NOASSERTION", "NONE"):
                homepage = ""

            deps.append(
                DependencyRecord(
                    name=name,
                    version=str(pkg.get("versionInfo") or ""),
                    raw_license=raw_lic,
                    spdx_expression=spdx,
                    source_file=str(path),
                    ecosystem="sbom",
                    homepage=homepage,
                    copyright_notice=copyright_text,
                )
            )

    return ParsedManifest(source_file=str(path), outbound_license=outbound, dependencies=deps)
