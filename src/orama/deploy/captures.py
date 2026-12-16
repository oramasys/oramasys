"""Synthetic, non-secret policy and installed-set captures for C7 binding.

These captures identify fixtures only. They do not run host verifiers, read a
checkout, or claim R5 completeness.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from pydantic import ValidationError

_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MAX_POLICY_BYTES = 65536


@dataclass(frozen=True)
class PolicyCapture:
    """Validated non-secret graph-policy identity, or an explicit absence/refusal."""

    status: str
    schema_version: str | None
    content_digest: str | None
    source_class: str


@dataclass(frozen=True)
class InstalledCapture:
    """Synthetic installed-set observation. Unobserved until a fixture digest is supplied."""

    status: str
    source_class: str
    fixture_digest: str | None


def capture_policy_bytes(raw: bytes | None) -> PolicyCapture:
    """Parse bounded policy JSON and record ``policy_id`` of validated non-secret content."""
    if raw is None:
        return PolicyCapture("absent", None, None, "absent")
    if len(raw) > _MAX_POLICY_BYTES:
        return PolicyCapture("refused", None, None, "refused")
    from orama.compat.policy import GraphPolicy

    try:
        policy = GraphPolicy.model_validate_json(raw)
        digest = policy.policy_id
    except (ValidationError, ValueError, TypeError, UnicodeError):
        return PolicyCapture("refused", None, None, "refused")
    return PolicyCapture(
        "fixture",
        str(policy.policy_schema_version),
        digest,
        "synthetic-fixture",
    )


def capture_installed_fixture(digest: str | None) -> InstalledCapture:
    """Record a synthetic installed digest, or mark the observation unobserved."""
    if digest is None:
        return InstalledCapture("unobserved", "synthetic-harness", None)
    if not _DIGEST.fullmatch(digest):
        return InstalledCapture("refused", "synthetic-harness", None)
    return InstalledCapture("fixture", "synthetic-harness", digest)
