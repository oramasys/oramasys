"""Public versus restricted loaded-configuration evidence, with redaction.

Public output is the ADR projection plus the closed consumption decision.
Restricted evidence is operator-review material for the synthetic harness only;
it still excludes credentials, raw secret-bearing configuration, paths, and
workstation identifiers.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import asdict
from typing import Any

from .binding import ConsumptionBinding, ConsumptionDecision
from .projection import PUBLIC_KEY_SET

RESTRICTED_SCHEMA = 1
REDACTED_PLACEHOLDER = "[redacted]"
ALWAYS_REDACTED = (
    "profile_path",
    "node_id",
    "endpoint",
    "primary_endpoint",
    "state_root",
    "server_account",
    "signer_account",
    "notes",
    "profile_sha256",
    "ORAMA_SERVING_PROFILE",
    "ORAMA_NODE_ID",
    "ORAMA_NODE_ROLE",
    "ORAMA_GRANT_SERVING",
    "hostname",
    "username",
    "raw_yaml",
    "exception",
)


def public_packet(binding: ConsumptionBinding, decision: ConsumptionDecision) -> dict[str, Any]:
    """Closed public packet: projection + consumption decision, no generation id."""
    projection = asdict(binding.projection)
    if set(projection) != PUBLIC_KEY_SET:
        raise ValueError("unknown-field")
    return {
        "schema": 1,
        "projection": {key: projection[key] for key in sorted(projection)},
        "consumption": {
            "schema": decision.schema,
            "outcome": decision.outcome,
            "source": decision.source,
            "refusal": decision.refusal,
            "serving": decision.serving,
            "qualification": decision.qualification,
        },
    }


def assemble_restricted(
    binding: ConsumptionBinding,
    decision: ConsumptionDecision,
    *,
    raw_inputs: Mapping[str, object] | None = None,
) -> dict[str, Any]:
    """Minimum synthetic restricted record. Secret-bearing values are dropped, not hashed."""
    redacted = list(ALWAYS_REDACTED)
    dropped: dict[str, str] = {}
    if raw_inputs:
        for key in raw_inputs:
            dropped[str(key)] = REDACTED_PLACEHOLDER
            if str(key) not in redacted:
                redacted.append(str(key))
    return {
        "schema": RESTRICTED_SCHEMA,
        "generation_id": binding.generation.identifier,
        "sequence": binding.generation.sequence,
        "entrypoint": "orama.deploy.synthetic_runtime:run_inert",
        "coverage": list(binding.coverage),
        "capture_status": binding.capture_status,
        "public_fingerprint": binding.public_fingerprint,
        "public_bytes": binding.public_bytes.decode("utf-8"),
        "policy_status": binding.policy.status,
        "policy_source_class": binding.policy.source_class,
        "policy_digest": binding.policy.content_digest,
        "policy_schema_version": binding.policy.schema_version,
        "installed_status": binding.installed.status,
        "installed_source_class": binding.installed.source_class,
        "installed_fixture_digest": binding.installed.fixture_digest,
        "serving": "inert",
        "consumption_outcome": decision.outcome,
        "consumption_refusal": decision.refusal,
        "qualification": decision.qualification,
        "filesystem_identity": "unsupported",
        "host_binding": "unobserved",
        "redacted_fields": redacted,
        "dropped_raw_inputs": dropped,
    }


def public_contains_markers(packet: Mapping[str, Any], markers: Iterable[str]) -> list[str]:
    """Return markers found in the public packet encoding, if any."""
    blob = _stringify(packet)
    return [marker for marker in markers if marker and marker in blob]


def restricted_leaks_markers(record: Mapping[str, Any], markers: Iterable[str]) -> list[str]:
    """Return markers that escaped redaction in restricted evidence."""
    blob = _stringify(record)
    return [marker for marker in markers if marker and marker in blob]


def _stringify(value: object) -> str:
    """Flatten a mapping for marker scans without adding new fields."""
    if isinstance(value, Mapping):
        return "".join(_stringify(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return "".join(_stringify(item) for item in value)
    return "" if value is None else str(value)
