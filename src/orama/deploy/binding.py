"""Bind a loaded-configuration capture to later synthetic consumption.

A binding is an immutable per-process generation derived from the same validated
loader inputs used by ``load_with_identity``. Consumers must present that
generation and matching policy/installed captures. This does not authorize
serving, start a service, or close R5.
"""
from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass, field
from typing import Mapping

from . import profile
from .captures import InstalledCapture, PolicyCapture
from .identity import LoadedIdentity, PublicProjection, load_with_identity
from .projection import (
    ProjectionError,
    canonical_public_bytes,
    parse_public_mapping,
    public_fingerprint,
)

CONSUMPTION_REFUSALS = frozenset({
    "missing-binding",
    "generation-mismatch",
    "stale-generation",
    "projection-mismatch",
    "unobserved-replacement",
    "unknown-schema",
    "unknown-field",
    "capture-failed",
    "load-refused",
    "policy-mismatch",
    "provenance-mismatch",
})
COVERAGE_SYNTHETIC = (
    "profile-loader",
    "synthetic-policy",
    "synthetic-installed",
    "process-generation",
)
ENTRYPOINT = "orama.deploy.synthetic_runtime:run_inert"


@dataclass(frozen=True)
class ProcessGeneration:
    """Opaque per-process/reload generation. Not a public identifier."""

    identifier: str
    sequence: int


@dataclass(frozen=True)
class ConsumptionBinding:
    """Immutable capture bound to one synthetic process generation."""

    generation: ProcessGeneration
    projection: PublicProjection
    public_bytes: bytes
    public_fingerprint: str
    policy: PolicyCapture
    installed: InstalledCapture
    coverage: tuple[str, ...]
    _effective_bytes: bytes | None = field(repr=False)
    serving: str = "inert"
    capture_status: str = "complete-synthetic"


@dataclass(frozen=True)
class ConsumptionDecision:
    """Public, closed consumption outcome. No generation id or private fields."""

    schema: int
    outcome: str
    source: str
    refusal: str | None
    serving: str
    qualification: str


def new_generation(sequence: int = 1) -> ProcessGeneration:
    """Allocate an opaque generation identifier for this process instance or reload."""
    if sequence < 1:
        raise ValueError("sequence must be a positive integer")
    return ProcessGeneration(secrets.token_hex(16), sequence)


def _effective_bytes(effective: profile.EffectiveNode | None) -> bytes | None:
    """Snapshot the effective fixture for private in-process equality checks."""
    if effective is None:
        return None
    return json.dumps(asdict(effective), sort_keys=True, allow_nan=False).encode()


def bind_loaded_identity(
    loaded: LoadedIdentity,
    *,
    policy: PolicyCapture,
    installed: InstalledCapture,
    generation: ProcessGeneration | None = None,
) -> ConsumptionBinding:
    """Freeze public bytes and fixture captures into one generation.

    A refused or unencodable capture still yields a binding so consumption can
    refuse qualification; it never invents a successful identity.
    """
    generation = generation or new_generation()
    try:
        public_bytes = canonical_public_bytes(loaded.projection)
        fingerprint = public_fingerprint(public_bytes)
        effective_bytes = _effective_bytes(loaded.effective)
        capture_status = (
            "refused"
            if loaded.projection.outcome == "refused"
            or effective_bytes is None
            or policy.status == "refused"
            or installed.status == "refused"
            else "complete-synthetic"
        )
        projection = loaded.projection
    except (ValueError, TypeError):
        effective_bytes = None
        projection = PublicProjection(
            1, "refused", "refused", None, None, None, "unknown", "capture-failed",
        )
        public_bytes = canonical_public_bytes(projection)
        fingerprint = public_fingerprint(public_bytes)
        capture_status = "refused"
    return ConsumptionBinding(
        generation=generation,
        projection=projection,
        public_bytes=public_bytes,
        public_fingerprint=fingerprint,
        policy=policy,
        installed=installed,
        coverage=COVERAGE_SYNTHETIC,
        _effective_bytes=effective_bytes,
        serving="inert",
        capture_status=capture_status,
    )


def consume_bound(
    binding: ConsumptionBinding | None,
    *,
    offered_effective: profile.EffectiveNode | None = None,
    offered_load: LoadedIdentity | None = None,
    offered_generation: str | None = None,
    offered_sequence: int | None = None,
    offered_policy: PolicyCapture | None = None,
    offered_installed: InstalledCapture | None = None,
    offered_public: Mapping[str, object] | None = None,
) -> ConsumptionDecision:
    """Accept only configuration whose loaded identity matches the bound capture.

    Serving remains inert on every path. A synthetic match is incomplete
    qualification, never R5 or activation.
    """
    refused = _refuse
    if binding is None:
        return refused("missing-binding")
    if offered_sequence is not None and type(offered_sequence) is not int:
        return refused("generation-mismatch")
    if offered_generation is not None and offered_generation != binding.generation.identifier:
        if (
            offered_sequence is not None
            and offered_sequence < binding.generation.sequence
        ):
            return refused("stale-generation")
        return refused("generation-mismatch")
    if offered_sequence is not None and offered_sequence != binding.generation.sequence:
        if offered_sequence < binding.generation.sequence:
            return refused("stale-generation")
        return refused("generation-mismatch")
    if binding.projection.outcome == "refused":
        code = binding.projection.refusal if binding.projection.refusal in CONSUMPTION_REFUSALS else "load-refused"
        return refused(code or "load-refused")
    if offered_public is not None:
        try:
            parsed = parse_public_mapping(offered_public)
        except ProjectionError as error:
            return refused(error.code if error.code in CONSUMPTION_REFUSALS else "unknown-schema")
        if canonical_public_bytes(parsed) != binding.public_bytes:
            return refused("projection-mismatch")
    try:
        if offered_load is not None:
            if (
                canonical_public_bytes(offered_load.projection) != binding.public_bytes
                or _effective_bytes(offered_load.effective) != binding._effective_bytes
            ):
                return refused("unobserved-replacement")
            if offered_effective is None:
                offered_effective = offered_load.effective
        if offered_effective is not None and _effective_bytes(offered_effective) != binding._effective_bytes:
            return refused("projection-mismatch")
    except (ValueError, TypeError):
        return refused("capture-failed")
    if binding.policy.status == "refused" or (
        offered_policy is not None and offered_policy != binding.policy
    ):
        return refused("policy-mismatch")
    if binding.installed.status == "refused" or (
        offered_installed is not None and offered_installed != binding.installed
    ):
        return refused("provenance-mismatch")
    if binding.capture_status == "refused":
        return refused("capture-failed")
    if any(value is None for value in (
        offered_generation, offered_sequence, offered_effective, offered_policy, offered_installed,
    )):
        return refused("missing-binding")
    return ConsumptionDecision(
        schema=1,
        outcome="bound-inert",
        source="synthetic-harness",
        refusal=None,
        serving="inert",
        qualification="incomplete-synthetic",
    )


def _refuse(code: str) -> ConsumptionDecision:
    """Return a public refusal that never enables serving."""
    if code not in CONSUMPTION_REFUSALS:
        code = "capture-failed"
    return ConsumptionDecision(
        schema=1,
        outcome="refused",
        source="synthetic-harness",
        refusal=code,
        serving="inert",
        qualification="refused",
    )


def load_and_bind(
    env: Mapping[str, str],
    *,
    policy: PolicyCapture,
    installed: InstalledCapture,
    generation: ProcessGeneration | None = None,
) -> tuple[LoadedIdentity, ConsumptionBinding]:
    """Load once and bind the resulting identity in the same operation."""
    loaded = load_with_identity(env)
    return loaded, bind_loaded_identity(
        loaded, policy=policy, installed=installed, generation=generation,
    )
