"""Zero-dependency TOML loader with Python 3.10 fallback.

Uses standard library ``tomllib`` on Python 3.11+ and provides a self-contained
subset parser covering PEP 621 / Poetry ``pyproject.toml`` structures on Python 3.10.
"""

from __future__ import annotations

import ast
import re
from typing import Any

try:
    import tomllib as _tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 path
    _tomllib = None  # type: ignore[assignment]


class TomlParseError(ValueError):
    """Raised when a TOML document cannot be parsed."""


def loads(text: str) -> dict[str, Any]:
    """Parse a TOML string into a Python dictionary."""
    if _tomllib is not None:
        try:
            return _tomllib.loads(text)
        except Exception as exc:  # noqa: BLE001
            raise TomlParseError(str(exc)) from exc
    return _fallback_loads(text)


def _strip_comment(line: str) -> str:
    """Strip an unquoted TOML `#` comment from a single line."""
    in_double = False
    in_single = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif ch == "#" and not in_double and not in_single:
            return line[:idx]
    return line


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split text on ``sep`` while respecting quotes, brackets, and braces."""
    parts: list[str] = []
    buf: list[str] = []
    depth_sq = 0
    depth_br = 0
    in_double = False
    in_single = False
    escaped = False

    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if not in_double and not in_single:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br -= 1
            elif ch == sep and depth_sq == 0 and depth_br == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)

    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_key_path(raw_key: str) -> list[str]:
    parts: list[str] = []
    for segment in _split_top_level(raw_key, sep="."):
        seg = segment.strip()
        if (seg.startswith('"') and seg.endswith('"')) or (
            seg.startswith("'") and seg.endswith("'")
        ):
            parts.append(seg[1:-1])
        else:
            parts.append(seg)
    return [p for p in parts if p]


def _parse_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        inner = val[3:-3]
        return inner.lstrip("\r\n")
    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        inner = val[3:-3]
        return inner.lstrip("\r\n")
    if val.startswith('"') and val.endswith('"'):
        try:
            return ast.literal_eval(val)
        except Exception as exc:  # noqa: BLE001
            raise TomlParseError(f"Invalid TOML string: {val}") from exc
    if val.startswith("'") and val.endswith("'"):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_value(item) for item in _split_top_level(inner, sep=",") if item]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        table: dict[str, Any] = {}
        if not inner:
            return table
        for entry in _split_top_level(inner, sep=","):
            if "=" not in entry:
                raise TomlParseError(f"Invalid inline table entry: {entry}")
            k_raw, v_raw = entry.split("=", 1)
            _set_nested(table, _parse_key_path(k_raw.strip()), _parse_value(v_raw.strip()))
        return table
    clean_num = val.replace("_", "")
    if re.fullmatch(r"[+-]?\d+", clean_num):
        return int(clean_num)
    if re.fullmatch(r"[+-]?\d+\.\d+([eE][+-]?\d+)?", clean_num):
        return float(clean_num)
    return val


def _set_nested(target: dict[str, Any], key_path: list[str], value: Any) -> None:
    node = target
    for part in key_path[:-1]:
        existing = node.get(part)
        if not isinstance(existing, dict):
            existing = {}
            node[part] = existing
        node = existing
    if key_path:
        node[key_path[-1]] = value


def _get_or_create_table(root: dict[str, Any], key_path: list[str]) -> dict[str, Any]:
    node = root
    for part in key_path:
        existing = node.get(part)
        if isinstance(existing, list) and existing and isinstance(existing[-1], dict):
            node = existing[-1]
        elif isinstance(existing, dict):
            node = existing
        else:
            new_table: dict[str, Any] = {}
            node[part] = new_table
            node = new_table
    return node


def _brackets_balanced(value_str: str) -> bool:
    depth_sq = 0
    depth_br = 0
    in_double = False
    in_single = False
    escaped = False
    for ch in value_str:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        elif not in_double and not in_single:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br -= 1
    return depth_sq <= 0 and depth_br <= 0 and not in_double and not in_single


def _fallback_loads(text: str) -> dict[str, Any]:
    """Pure-Python TOML parser fallback for Python 3.10."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    idx = 0

    while idx < len(lines):
        raw_line = _strip_comment(lines[idx]).strip()
        idx += 1
        if not raw_line:
            continue

        if raw_line.startswith("[[") and raw_line.endswith("]]"):
            path = _parse_key_path(raw_line[2:-2].strip())
            if not path:
                raise TomlParseError(f"Empty array table header: {raw_line}")
            parent = _get_or_create_table(root, path[:-1])
            arr = parent.setdefault(path[-1], [])
            if not isinstance(arr, list):
                raise TomlParseError(f"Key {path[-1]!r} is not an array of tables")
            item: dict[str, Any] = {}
            arr.append(item)
            current = item
            continue

        if raw_line.startswith("[") and raw_line.endswith("]"):
            path = _parse_key_path(raw_line[1:-1].strip())
            if not path:
                raise TomlParseError(f"Empty table header: {raw_line}")
            current = _get_or_create_table(root, path)
            continue

        if "=" not in raw_line:
            raise TomlParseError(f"Expected key = value assignment: {raw_line}")

        key_part, val_part = raw_line.split("=", 1)
        key_path = _parse_key_path(key_part.strip())
        val_buf = val_part.strip()

        # Handle multi-line triple-quoted strings
        for quote in ('"""', "'''"):
            if val_buf.startswith(quote) and (len(val_buf) < 6 or not val_buf.endswith(quote)):
                chunks = [val_buf]
                while idx < len(lines):
                    next_raw = lines[idx]
                    idx += 1
                    chunks.append(next_raw)
                    if quote in next_raw:
                        break
                val_buf = "\n".join(chunks).strip()
                break

        # Handle multi-line arrays / inline tables
        while not _brackets_balanced(val_buf) and idx < len(lines):
            next_line = _strip_comment(lines[idx]).strip()
            idx += 1
            if next_line:
                val_buf = f"{val_buf} {next_line}"

        if not _brackets_balanced(val_buf):
            raise TomlParseError(f"Unterminated TOML value for key {key_part.strip()!r}")

        _set_nested(current, key_path, _parse_value(val_buf))

    return root
