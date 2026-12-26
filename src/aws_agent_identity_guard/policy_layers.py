"""Bounded policy-layer evaluation, not deployed AWS effective permissions.

Only unconditional Action/Resource statements with exact or single trailing
wildcard patterns are supported. Unsupported syntax is UNKNOWN, never a grant.
The caller supplies policy layers explicitly; absent layers are not inferred.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_BYTES = 32768
MAX_STATEMENTS = 32
MAX_POLICIES = 16
MAX_PATTERNS = 64


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _arn(value: str) -> bool:
    return bool(re.fullmatch(r"arn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]*:(?:[0-9]{12})?:[!-~]+", value))


def _patterns(value: Any, *, action: bool = False) -> list[str]:
    items = value if isinstance(value, list) else [value]
    if not 1 <= len(items) <= MAX_PATTERNS:
        raise ValueError("unsupported pattern count")
    for item in items:
        if (
            not isinstance(item, str)
            or not item
            or (action and not re.fullmatch(r"\*|[A-Za-z0-9-]+:(?:[A-Za-z0-9]+\*?|\*)", item))
            or (not action and item != "*" and not _arn(item))
            or len(item) > 1024
            or "\u0024{" in item
            or "?" in item
            or "[" in item
            or "]" in item
            or item.count("*") > 1
            or ("*" in item and not item.endswith("*"))
        ):
            raise ValueError("unsupported pattern")
    return items


def _match(pattern: str, value: str, *, insensitive: bool = False) -> bool:
    if insensitive:
        pattern, value = pattern.lower(), value.lower()
    if pattern.endswith("*"):
        return value.startswith(pattern[:-1])
    return pattern == value


def _document(raw: str, action: str, resource: str) -> tuple[bool, bool, bool]:
    """Return definite deny, definite allow, unsupported-statement presence."""
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_BYTES:
        raise ValueError("invalid policy bytes")
    doc = json.loads(raw, object_pairs_hook=_unique)
    if (
        not isinstance(doc, dict)
        or set(doc) - {"Version", "Id", "Statement"}
        or doc.get("Version", "2012-10-17") != "2012-10-17"
        or ("Id" in doc and not isinstance(doc["Id"], str))
    ):
        raise ValueError("unsupported policy document")
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not 1 <= len(statements) <= MAX_STATEMENTS:
        raise ValueError("invalid statements")
    deny = allow = unknown = False
    for statement in statements:
        if not isinstance(statement, dict):
            unknown = True
            continue
        if (
            set(statement) - {"Sid", "Effect", "Action", "Resource"}
            or statement.get("Effect") not in ("Allow", "Deny")
            or ("Sid" in statement and not isinstance(statement["Sid"], str))
        ):
            unknown = True
            continue
        try:
            actions = _patterns(statement.get("Action"), action=True)
            resources = _patterns(statement.get("Resource"))
        except ValueError:
            unknown = True
            continue
        if any(_match(p, action, insensitive=True) for p in actions) and any(
            _match(p, resource) for p in resources
        ):
            if statement["Effect"] == "Deny":
                deny = True
            else:
                allow = True
    return deny, allow, unknown


def evaluate_supplied_layers(
    *,
    action: str,
    resource: str,
    identity: list[str],
    boundary: list[str] | None = None,
    session: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate a concrete request within explicitly supplied policy documents.

    Identity documents union their grants. Each supplied boundary/session layer
    must independently grant the request. Any supported explicit deny wins.
    Missing policies, SCPs, resource grants, conditions, service semantics and
    deployed principal context are not inferred.
    """
    scope = "supplied unconditional policy subset; not effective AWS authorization"
    result: dict[str, Any] = {
        "decision": "UNKNOWN",
        "effective_permissions": "UNKNOWN",
        "scope": scope,
        "layers": {},
    }
    if (
        not isinstance(action, str)
        or not re.fullmatch(r"[A-Za-z0-9-]+:[A-Za-z0-9]+", action)
        or len(action) > 128
        or not isinstance(resource, str)
        or not _arn(resource)
        or len(resource) > 1024
        or any(ch in resource for ch in "*?[]")
        or "\u0024{" in resource
    ):
        return result
    layers = {"identity": identity, "boundary": boundary, "session": session}
    states: list[str] = []
    for name, documents in layers.items():
        if documents is None and name != "identity":
            result["layers"][name] = "NOT_SUPPLIED"
            continue
        if not isinstance(documents, list) or not 1 <= len(documents) <= MAX_POLICIES:
            state = "UNKNOWN"
        else:
            deny = allow = unknown = False
            for raw in documents:
                try:
                    d, a, u = _document(raw, action, resource)
                except (ValueError, TypeError, RecursionError, UnicodeError):
                    unknown = True
                    continue
                deny, allow, unknown = deny or d, allow or a, unknown or u
            if deny:
                state = "EXPLICIT_DENY"
            elif unknown:
                state = "UNKNOWN"
            elif allow:
                state = "GRANTED_BY_SUPPLIED_LAYER"
            else:
                state = "NO_MATCHING_GRANT"
        states.append(state)
        result["layers"][name] = state
    if "EXPLICIT_DENY" in states:
        result["decision"] = "EXPLICIT_DENY"
    elif "UNKNOWN" in states:
        result["decision"] = "UNKNOWN"
    elif "NO_MATCHING_GRANT" in states:
        result["decision"] = "NO_MATCHING_GRANT"
    elif states:
        result["decision"] = "GRANTED_BY_SUPPLIED_LAYERS"
    return result
