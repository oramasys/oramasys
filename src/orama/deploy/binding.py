"""Bind a loaded-configuration capture to later synthetic consumption.

A binding is an immutable per-process generation derived from the same validated
loader inputs used by ``load_with_identity``. Consumers must present that
generation and matching policy/installed captures. This does not authorize
serving, start a service, or close R5.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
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
        capture_status = "refused" if loaded.projection.outcome == "refused" else "complete-synthetic"
        projection = loaded.projection
    except ProjectionError:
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
        serving="inert",
        capture_status=capture_status,
    )


def observe_effective(effective: profile.EffectiveNode | None, bound: PublicProjection) -> PublicProjection:
    """Re-project currently held effective topology against the bound classifications."""
    if effective is None:
        return PublicProjection(1, "refused", "refused", None, None, None, bound.role_override, "load-refused")
    serving = "applicable" if effective.role in profile.SERVER_ROLES else "not-applicable"
    outcome = "loaded" if effective.source == "profile" else "fallback"
    return PublicProjection(
        1,
        outcome,
        effective.source,
        effective.role,
        serving,
        effective.public_state,
        bound.role_override,
        None,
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
    if binding.capture_status == "refused" or binding.projection.outcome == "refused":
        code = binding.projection.refusal if binding.projection.refusal in CONSUMPTION_REFUSALS else "load-refused"
        return refused(code or "load-refused")
    if offered_public is not None:
        try:
            parsed = parse_public_mapping(offered_public)
        except ProjectionError as error:
            return refused(error.code if error.code in CONSUMPTION_REFUSALS else "unknown-schema")
        if canonical_public_bytes(parsed) != binding.public_bytes:
            return refused("projection-mismatch")
    if offered_load is not None:
        try:
            current_bytes = canonical_public_bytes(offered_load.projection)
        except ProjectionError:
            return refused("capture-failed")
        if current_bytes != binding.public_bytes:
            return refused("unobserved-replacement")
        if offered_load.effective is not None:
            offered_effective = offered_load.effective
    if offered_effective is not None:
        observed = observe_effective(offered_effective, binding.projection)
        try:
            observed_bytes = canonical_public_bytes(observed)
        except ProjectionError:
            return refused("projection-mismatch")
        if observed_bytes != binding.public_bytes:
            return refused("projection-mismatch")
    if offered_policy is not None and offered_policy != binding.policy:
        return refused("policy-mismatch")
    if offered_installed is not None and offered_installed != binding.installed:
        return refused("provenance-mismatch")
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
