"""JSON-schema helpers for the routed LLM client.

``validate`` checks a parsed answer against the schema a caller asked for (the
subset the services use: type, enum, const, properties, required,
additionalProperties, items, anyOf/oneOf/allOf, $ref into $defs, bounds).
``native_schema`` rewrites a schema into the strict subset Anthropic's
``output_config.format`` and OpenAI's strict ``json_schema`` accept; the
original schema stays the one answers are validated against, so a constraint
the provider cannot enforce is still checked here and repaired.
"""

from __future__ import annotations

import copy
import json
from typing import Any

_DROPPED = frozenset(
    {
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
        "maxItems",
        "uniqueItems",
        "default",
        "$schema",
        "nullable",
        "format",
    }
)


def _type_names(node: dict[str, Any]) -> list[str]:
    raw = node.get("type")
    if raw is None:
        return []
    names = raw if isinstance(raw, list) else [raw]
    out = [str(n).lower() for n in names]
    if node.get("nullable") and "null" not in out:
        out.append("null")
    return out


def _is_type(value: Any, name: str) -> bool:
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "array":
        return isinstance(value, list)
    if name == "object":
        return isinstance(value, dict)
    if name == "null":
        return value is None
    return True


def _resolve(root: dict[str, Any], ref: str) -> dict[str, Any]:
    node: Any = root
    for part in ref.lstrip("#/").split("/"):
        if part:
            node = node.get(part, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def validate(instance: Any, schema: dict[str, Any]) -> list[str]:
    """Why ``instance`` does not match ``schema``; an empty list when it does."""
    errors: list[str] = []
    _check(instance, schema, schema, "$", errors, 0)
    return errors


def _check_type(value: Any, node: dict[str, Any], path: str, errors: list[str]) -> bool:
    names = _type_names(node)
    if names and not any(_is_type(value, n) for n in names):
        errors.append(f"{path}: expected {'|'.join(names)}, got {type(value).__name__}")
        return False
    return True


def _check_object(
    value: dict[str, Any],
    node: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
    depth: int,
) -> None:
    props = node.get("properties") or {}
    for key in node.get("required") or []:
        if key not in value:
            errors.append(f"{path}: missing required property {key!r}")
    for key, sub in props.items():
        if key in value:
            _check(value[key], sub, root, f"{path}.{key}", errors, depth + 1)
    if node.get("additionalProperties") is False:
        for key in value:
            if key not in props:
                errors.append(f"{path}: unexpected property {key!r}")


def _check_array(
    value: list[Any],
    node: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
    depth: int,
) -> None:
    if "minItems" in node and len(value) < node["minItems"]:
        errors.append(f"{path}: fewer than {node['minItems']} items")
    if "maxItems" in node and len(value) > node["maxItems"]:
        errors.append(f"{path}: more than {node['maxItems']} items")
    items = node.get("items")
    if isinstance(items, dict):
        for i, item in enumerate(value):
            _check(item, items, root, f"{path}[{i}]", errors, depth + 1)


def _check_scalar(
    value: Any, node: dict[str, Any], path: str, errors: list[str]
) -> None:
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{path}: shorter than {node['minLength']}")
        if "maxLength" in node and len(value) > node["maxLength"]:
            errors.append(f"{path}: longer than {node['maxLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in node and value < node["minimum"]:
            errors.append(f"{path}: below {node['minimum']}")
        if "maximum" in node and value > node["maximum"]:
            errors.append(f"{path}: above {node['maximum']}")


def _check_combinators(
    value: Any,
    node: dict[str, Any],
    root: dict[str, Any],
    path: str,
    errors: list[str],
    depth: int,
) -> None:
    for sub in node.get("allOf") or []:
        _check(value, sub, root, path, errors, depth + 1)
    for key in ("anyOf", "oneOf"):
        options = node.get(key)
        if options and not any(
            not _sub_errors(value, o, root, path, depth) for o in options
        ):
            errors.append(f"{path}: matches none of {key}")


def _sub_errors(
    value: Any, node: dict[str, Any], root: dict[str, Any], path: str, depth: int
) -> list[str]:
    found: list[str] = []
    _check(value, node, root, path, found, depth + 1)
    return found


def _check(
    value: Any,
    node: Any,
    root: dict[str, Any],
    path: str,
    errors: list[str],
    depth: int,
) -> None:
    if not isinstance(node, dict) or depth > 40:
        return
    if "$ref" in node:
        node = _resolve(root, str(node["$ref"]))
    if "const" in node and value != node["const"]:
        errors.append(f"{path}: expected {node['const']!r}")
    if "enum" in node and value not in node["enum"]:
        errors.append(f"{path}: {value!r} not in enum")
    _check_combinators(value, node, root, path, errors, depth)
    if not _check_type(value, node, path, errors):
        return
    if isinstance(value, dict):
        _check_object(value, node, root, path, errors, depth)
    elif isinstance(value, list):
        _check_array(value, node, root, path, errors, depth)
    else:
        _check_scalar(value, node, path, errors)


def is_object_schema(schema: dict[str, Any]) -> bool:
    names = _type_names(schema)
    return "object" in names or (not names and "properties" in schema)


def wrap_root(schema: dict[str, Any]) -> dict[str, Any]:
    """An object schema holding ``schema`` under ``result``: providers' native
    structured output needs an object at the root."""
    return {
        "type": "object",
        "properties": {"result": schema},
        "required": ["result"],
        "additionalProperties": False,
    }


def native_schema(schema: dict[str, Any], *, all_required: bool) -> dict[str, Any]:
    """``schema`` rewritten for a provider's native structured output: closed
    objects, lower-case types and no keywords the providers reject. With
    ``all_required`` (OpenAI strict) every property is required and an optional
    one becomes nullable instead."""
    return _native(copy.deepcopy(schema), all_required)


def _nullable(node: dict[str, Any]) -> dict[str, Any]:
    names = node.get("type")
    if isinstance(names, str):
        node["type"] = [names, "null"] if names != "null" else names
    elif isinstance(names, list) and "null" not in names:
        node["type"] = [*names, "null"]
    elif names is None:
        return {"anyOf": [node, {"type": "null"}]}
    return node


def _native_object(node: dict[str, Any], all_required: bool) -> None:
    props = node.get("properties") or {}
    node["additionalProperties"] = False
    if all_required:
        required = set(node.get("required") or [])
        for key in list(props):
            if key not in required:
                props[key] = _nullable(props[key])
        node["required"] = list(props)
    for key in list(props):
        props[key] = _native(props[key], all_required)


def _native(node: Any, all_required: bool) -> Any:
    if isinstance(node, list):
        return [_native(n, all_required) for n in node]
    if not isinstance(node, dict):
        return node
    had_nullable = bool(node.get("nullable"))
    for key in list(node):
        if key in _DROPPED:
            del node[key]
        elif key == "minItems" and node[key] not in (0, 1):
            del node[key]
    if isinstance(node.get("type"), str):
        node["type"] = node["type"].lower()
    elif isinstance(node.get("type"), list):
        node["type"] = [str(n).lower() for n in node["type"]]
    if had_nullable:
        node = _nullable(node)
    if "object" in _type_names(node) or "properties" in node:
        _native_object(node, all_required)
    if isinstance(node.get("items"), dict):
        node["items"] = _native(node["items"], all_required)
    for key in ("anyOf", "oneOf", "allOf"):
        if key in node:
            node[key] = _native(node[key], all_required)
    for key in ("$defs", "definitions"):
        if isinstance(node.get(key), dict):
            node[key] = {k: _native(v, all_required) for k, v in node[key].items()}
    return node


def extract_json(text: str) -> Any:
    """The JSON value in a model answer: the text itself, else the first
    object or array found inside prose or a code fence. Raises ValueError."""
    body = text.strip()
    if body.startswith("```"):
        inner = body.strip("`")
        first, _, rest = inner.partition("\n")
        body = (rest if rest and first.strip().isalnum() else inner).strip()
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        pass
    decoder = json.JSONDecoder()
    for start, ch in enumerate(body):
        if ch in "{[":
            try:
                value, _ = decoder.raw_decode(body[start:])
                return value
            except json.JSONDecodeError:
                continue
    raise ValueError("no JSON value in the answer")
