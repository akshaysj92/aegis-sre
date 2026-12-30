"""Safe YAML/JSON configuration loader.

Uses PyYAML (yaml.safe_load) when installed and falls back to a small,
deterministic parser for the YAML subset used in AegisSRE configs
(mappings, sequences, comments, booleans, ints, floats, quoted strings, []).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def load_data_file(path: Path | str) -> dict[str, Any]:
    """Load a YAML or JSON mapping from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    data = json.loads(text) if file_path.suffix.lower() == ".json" else _load_yaml_safe(text)

    if not isinstance(data, dict):
        raise ValueError(f"Expected top-level mapping in {file_path}, got {type(data).__name__}")
    return data


def _load_yaml_safe(text: str) -> Any:
    try:
        import yaml

        return yaml.safe_load(text)
    except ImportError:
        return _parse_yaml_subset(text)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx]
    return line


def _parse_scalar(raw: str) -> Any:
    value = raw.strip()
    if value == "" or value in {"null", "Null", "NULL", "~"}:
        return None
    if value in {"true", "True", "TRUE"}:
        return True
    if value in {"false", "False", "FALSE"}:
        return False
    if value == "[]":
        return []
    if value == "{}":
        return {}
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value


def _split_kv(content: str) -> tuple[str, str]:
    key, sep, rest = content.partition(":")
    if not sep:
        raise ValueError(f"Invalid YAML mapping line: {content!r}")
    return key.strip().strip("\"'"), rest.strip()


def _parse_yaml_subset(text: str) -> Any:
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))

    if not tokens:
        return {}

    def parse_block(index: int, expected_indent: int) -> tuple[Any, int]:
        if tokens[index][1].startswith("- "):
            return parse_seq(index, expected_indent)
        return parse_map(index, expected_indent)

    def parse_seq(index: int, indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while index < len(tokens):
            cur_indent, content = tokens[index]
            if cur_indent < indent or not content.startswith("- "):
                break
            if cur_indent > indent:
                raise ValueError(f"Unexpected sequence indentation at {content!r}")
            after_dash = content[2:].strip()
            index += 1
            if not after_dash:
                if index < len(tokens) and tokens[index][0] > indent:
                    val, index = parse_block(index, tokens[index][0])
                    items.append(val)
                else:
                    items.append(None)
                continue
            if _looks_like_mapping_entry(after_dash):
                key, rest = _split_kv(after_dash)
                obj: dict[str, Any] = {}
                if rest == "":
                    if index < len(tokens) and tokens[index][0] > indent:
                        val, index = parse_block(index, tokens[index][0])
                        obj[key] = val
                    else:
                        obj[key] = None
                else:
                    obj[key] = _parse_scalar(rest)
                map_indent = indent + 2
                if index < len(tokens) and tokens[index][0] >= map_indent:
                    extra_indent = tokens[index][0]
                    extra, index = parse_map(index, extra_indent)
                    obj.update(extra)
                items.append(obj)
            else:
                items.append(_parse_scalar(after_dash))
        return items, index

    def parse_map(index: int, indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while index < len(tokens):
            cur_indent, content = tokens[index]
            if cur_indent < indent or content.startswith("- "):
                break
            if cur_indent > indent:
                raise ValueError(f"Unexpected mapping indentation at {content!r}")
            key, rest = _split_kv(content)
            index += 1
            if rest == "":
                if index < len(tokens) and tokens[index][0] > indent:
                    val, index = parse_block(index, tokens[index][0])
                    mapping[key] = val
                else:
                    mapping[key] = None
            else:
                mapping[key] = _parse_scalar(rest)
        return mapping, index

    result, _ = parse_block(0, tokens[0][0])
    return result


def _looks_like_mapping_entry(text: str) -> bool:
    if text.startswith(('"', "'")):
        quote = text[0]
        end = text.find(quote, 1)
        return end != -1 and end + 1 < len(text) and text[end + 1 :].lstrip().startswith(":")
    return ":" in text and (": " in text or text.endswith(":"))
