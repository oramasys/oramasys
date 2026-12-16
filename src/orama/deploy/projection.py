"""Canonical public projection encoding for loaded-configuration identity.

This module serializes only the ADR's closed public schema. It does not encode
paths, credentials, environment values, generation identifiers, or raw hashes.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from .identity import PublicProjection

PUBLIC_SCHEMA = 1
PUBLIC_KEYS = (
    "outcome",
    "public_state",
    "refusal",
    "role",
    "role_override",
    "schema",
    "serving_applicability",
    "source",
)
PUBLIC_KEY_SET = frozenset(PUBLIC_KEYS)
OUTCOMES = frozenset({"loaded", "fallback", "refused"})
SOURCES = frozenset({"profile", "no-profile", "unreadable-profile", "no-matching-node", "refused"})
ROLES = frozenset({"primary-server", "secondary-server", "client", "off"})
SERVING = frozenset({"applicable", "not-applicable"})
PUBLIC_STATES = frozenset({"local", "signed-publication"})
ROLE_OVERRIDES = frozenset({"absent", "same", "downgraded", "ignored", "unknown", "invalid"})
REFUSALS = frozenset({"load-refused", "profile-invalid", "os-mismatch", "role-override-invalid",
                      "startup-refused", "capture-failed"})


class ProjectionError(ValueError):
    """Closed-schema refusal for public projection parse or encode."""

    def __init__(self, code: str) -> None:
        """Record a fixed public code; never store exception text or raw input."""
        self.code = code
        super().__init__(code)


def projection_mapping(projection: PublicProjection) -> dict[str, Any]:
    """Return the closed public mapping, refusing unknown attributes."""
    data = asdict(projection)
    extra = set(data) - PUBLIC_KEY_SET
    if extra:
        raise ProjectionError("unknown-field")
    missing = PUBLIC_KEY_SET - set(data)
    if missing:
        raise ProjectionError("unknown-schema")
    return {key: data[key] for key in PUBLIC_KEYS}


def canonical_public_bytes(projection: PublicProjection) -> bytes:
    """UTF-8 canonical JSON: sorted keys, compact separators, no non-finite numbers."""
    payload = projection_mapping(projection)
    _validate_closed_values(payload)
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def public_fingerprint(public_bytes: bytes) -> str:
    """SHA-256 of canonical public bytes. Equality of projections only, not private identity."""
    return hashlib.sha256(public_bytes).hexdigest()


def parse_public_mapping(payload: Mapping[str, Any]) -> PublicProjection:
    """Accept only the closed public schema; unknown keys or versions refuse."""
    if not isinstance(payload, Mapping):
        raise ProjectionError("unknown-schema")
    keys = set(payload)
    if keys - PUBLIC_KEY_SET:
        raise ProjectionError("unknown-field")
    if PUBLIC_KEY_SET - keys:
        raise ProjectionError("unknown-schema")
    data = {key: payload[key] for key in PUBLIC_KEYS}
    _validate_closed_values(data)
    return PublicProjection(**data)


def _validate_closed_values(data: Mapping[str, Any]) -> None:
    """Refuse values outside the ADR enumerations."""
    if data["schema"] != PUBLIC_SCHEMA or type(data["schema"]) is not int:
        raise ProjectionError("unknown-schema")
    if any(value is not None and type(value) is not str
           for key, value in data.items() if key != "schema"):
        raise ProjectionError("unknown-schema")
    if data["outcome"] not in OUTCOMES:
        raise ProjectionError("unknown-schema")
    if data["source"] not in SOURCES:
        raise ProjectionError("unknown-schema")
    if data["role_override"] not in ROLE_OVERRIDES:
        raise ProjectionError("unknown-schema")
    if data["outcome"] == "refused":
        if data["role"] is not None or data["serving_applicability"] is not None or data["public_state"] is not None:
            raise ProjectionError("unknown-schema")
        if data["refusal"] not in REFUSALS:
            raise ProjectionError("unknown-schema")
        return
    if data["role"] not in ROLES or data["serving_applicability"] not in SERVING:
        raise ProjectionError("unknown-schema")
    if data["public_state"] not in PUBLIC_STATES and data["public_state"] is not None:
        raise ProjectionError("unknown-schema")
    if data["refusal"] is not None:
        raise ProjectionError("unknown-schema")
