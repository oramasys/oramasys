"""Named synthetic C7 entry point: load, bind, consume. No serving, no network.

This is not the host service manager, ``bin/serve``, or ``python -m orama.deploy.profile``.
It identifies only the fixtures it is given. Capture failure refuses qualification
and does not invent an effective configuration. Real startup wiring remains an
operator decision.
"""
from __future__ import annotations

from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from . import profile
from .binding import (
    ConsumptionBinding,
    ConsumptionDecision,
    bind_loaded_identity,
    consume_bound,
    new_generation,
)
from .captures import InstalledCapture, PolicyCapture, capture_installed_fixture, capture_policy_bytes
from .evidence import assemble_restricted, public_packet
from .identity import LoadedIdentity, load_with_identity

ENTRYPOINT = "orama.deploy.synthetic_runtime:run_inert"
CAPTURE_FAILURE_EFFECT = "refuse-qualification-synthetic-only"


@dataclass(frozen=True)
class InertRun:
    """One synthetic load/bind/consume interval. Serving is always inert."""

    entrypoint: str
    loaded: LoadedIdentity
    binding: ConsumptionBinding
    decision: ConsumptionDecision
    public: dict[str, object]
    restricted: dict[str, object]
    serving_permitted: bool
    grant_flag_present: bool


@contextmanager
def _pinned_os(os_name: str) -> Iterator[None]:
    """Pin the profile OS seam to a fixture value for this call only."""
    original = profile.running_os
    profile.running_os = lambda: os_name
    try:
        yield
    finally:
        profile.running_os = original


def run_inert(
    env: Mapping[str, str],
    *,
    os_name: str,
    policy_bytes: bytes | None = None,
    installed_digest: str | None = None,
    prior: ConsumptionBinding | None = None,
    offered_public: Mapping[str, object] | None = None,
) -> InertRun:
    """Load the profile once, bind a generation, and consume it without serving.

    A reload passes ``prior`` from the previous interval so the new generation
    can stale the old one. Environment keys are caller-supplied fixtures; this
    function does not read process environment or host files except through the
    existing profile loader and the supplied policy bytes.
    """
    captured_env = {
        key: env[key]
        for key in (profile.ENV_PROFILE, profile.ENV_NODE_ID, profile.ENV_NODE_ROLE, profile.ENV_GRANT_SERVING)
        if key in env
    }
    policy = capture_policy_bytes(policy_bytes)
    installed = capture_installed_fixture(installed_digest)
    sequence = 1 if prior is None else prior.generation.sequence + 1
    generation = new_generation(sequence)
    with _pinned_os(os_name):
        loaded = load_with_identity(captured_env)
    binding = bind_loaded_identity(
        loaded, policy=policy, installed=installed, generation=generation,
    )
    decision = consume_bound(
        binding,
        offered_effective=loaded.effective,
        offered_load=loaded,
        offered_generation=binding.generation.identifier,
        offered_sequence=binding.generation.sequence,
        offered_policy=policy,
        offered_installed=installed,
        offered_public=offered_public,
    )
    grant_present = bool((captured_env.get(profile.ENV_GRANT_SERVING) or "").strip())
    # Default matcher never approves; the harness never treats serving as permitted.
    permitted = False
    if loaded.effective is not None and not grant_present:
        permitted = profile.serving_permitted(loaded.effective, captured_env)
    public = public_packet(binding, decision)
    restricted = assemble_restricted(binding, decision, raw_inputs=captured_env)
    return InertRun(
        entrypoint=ENTRYPOINT,
        loaded=loaded,
        binding=binding,
        decision=decision,
        public=public,
        restricted=restricted,
        serving_permitted=permitted,
        grant_flag_present=grant_present,
    )


def consume_stale(prior: ConsumptionBinding, current: InertRun) -> ConsumptionDecision:
    """Offer a previous generation to a later interval; must refuse as stale or mismatched."""
    return consume_bound(
        current.binding,
        offered_generation=prior.generation.identifier,
        offered_sequence=prior.generation.sequence,
        offered_effective=current.loaded.effective,
    )


def consume_mutated_effective(run: InertRun, mutated: profile.EffectiveNode) -> ConsumptionDecision:
    """Consume an effective object that no longer matches the bound capture."""
    return consume_bound(
        run.binding,
        offered_effective=mutated,
        offered_generation=run.binding.generation.identifier,
        offered_sequence=run.binding.generation.sequence,
        offered_policy=run.binding.policy,
        offered_installed=run.binding.installed,
    )
