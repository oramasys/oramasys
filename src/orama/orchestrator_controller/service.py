"""The controller's admission pipeline: envelope, transport, capability, then the store.

Order is fixed and every step precedes any task or idempotency lookup (IC-3, IC-4, IC-28):

1. strict envelope validation and task/principal projection equality (``400``);
2. the Telos transport port (``401 transport.unverified``);
3. the optional header, through the injected validator (IC-29), then the round projection,
   through the injected RoundResolver (IC-28) (``400``);
4. the Phylax capability port, after which the controller re-checks the decision's
   principal, operation, task scope, audience, revocation and expiry (``401``/``403``);
5. the atomic store transition (``404``/``409`` or a receipt).

Any port that raises or answers with something unusable is a denial. Every refusal after the
transport check is audited with an opaque principal (or ``unknown``), the operation and the
code, never with proof material (IC-25). Refusals before it (steps 1 and 2) come from callers
nobody has verified, so they share one audit record per store until an operator reviews it.
"""
from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from itertools import islice

from orama.orchestrator_controller.envelope import (
    ClaimRequest,
    HeaderValidator,
    OPERATIONS,
    validate_opaque_id,
)
from orama.orchestrator_controller.ports import (
    CapabilityDecision,
    CapabilityQuery,
    CapabilityVerifier,
    DenyAllCapabilityVerifier,
    DenyAllTransportVerifier,
    RoundResolver,
    TransportAttestation,
    TransportDecision,
    TransportVerifier,
)
from orama.orchestrator_controller.refusals import CAPABILITY_DENIAL_CODES, ClaimRefused
from orama.orchestrator_controller.store import Admission, ClaimReceipt, Clock, ControllerStore


class ControllerService:
    """Admit requests through the Telos and Phylax ports and apply them to the store."""

    def __init__(
        self,
        store: ControllerStore,
        *,
        audience: str,
        clock: Clock,
        capability_verifier: CapabilityVerifier | None = None,
        transport_verifier: TransportVerifier | None = None,
        round_resolver: RoundResolver | None = None,
        max_admission_age: timedelta | None = None,
    ) -> None:
        """Compose the service; missing ports default to deny-all adapters.

        ``audience`` is this controller's opaque identity that every capability must name.
        ``clock`` is the time used to re-check capability expiry. ``round_resolver`` is
        required whenever a request carries ``correlation_round_ref`` and refuses 400 when
        it is absent (IC-28).
        """
        if max_admission_age is not None and (not isinstance(max_admission_age, timedelta) or max_admission_age <= timedelta(0)):
            raise ValueError("max_admission_age must be positive")
        self._max_admission_age = max_admission_age
        self._store = store
        self._audience = validate_opaque_id(audience, "audience")
        self._clock = clock
        self._capability = capability_verifier or DenyAllCapabilityVerifier()
        self._transport = transport_verifier or DenyAllTransportVerifier()
        self._round_resolver = round_resolver

    def submit(
        self,
        body: Mapping[str, object],
        *,
        transport: TransportAttestation | None,
        header: Mapping[str, object] | None = None,
        header_validator: HeaderValidator | None = None,
    ) -> ClaimReceipt:
        """Admit and apply one request, returning its receipt or raising ``ClaimRefused``.

        An optional header is validated by the injected callable after transport
        verification, so an unverified caller cannot drive the validator, and before the
        round, capability or state lookup. A header without a validator, or an invalid
        header, refuses ``400`` before the capability port. Omitting both preserves the
        Doc 68-only behavior.
        """
        operation, principal_hint = _hints(body)
        transport_verified = False
        try:
            request = ClaimRequest.from_mapping(body)
            self._check_transport(transport)
            transport_verified = True
            if header is not None:
                request = request.with_header(header, header_validator)
            self._check_round_projection(request)
            admission = self._check_capability(request)
            return self._store.apply_admitted(request, admission)
        except ClaimRefused as refusal:
            self._store.record_refusal(
                operation, principal_hint, refusal.code, transport_verified=transport_verified
            )
            raise

    def _check_round_projection(self, request: ClaimRequest) -> None:
        """Resolve a round projection before capability or state lookup (IC-28).

        Runs after transport verification so an unverified caller cannot probe which
        round records exist through the distinct round refusal codes. The resolver and
        everything read from its result (iteration, ``round_id``) are untrusted: any
        exception raised there, including a foreign ``ClaimRefused``, becomes
        ``round.resolution_failed`` with the cause chained, so no other stage is blamed.
        Only the controller's own ``round.not_unique`` and ``envelope.projection_mismatch``
        are raised outside that boundary.
        """
        if request.correlation_round_ref is None:
            return
        if self._round_resolver is None:
            raise ClaimRefused("round.resolver_absent")
        try:
            records = self._round_resolver.resolve(request.correlation_round_ref)
            candidates = _first_two_records(records)
            found = candidates[0].round_id if len(candidates) == 1 else None
        except Exception as error:  # noqa: BLE001 - the resolver and its result are untrusted
            raise ClaimRefused("round.resolution_failed") from error
        if len(candidates) != 1:
            raise ClaimRefused("round.not_unique")
        if type(found) is not str or found != request.correlation_round_ref:
            raise ClaimRefused("envelope.projection_mismatch")

    def _check_transport(self, attestation: TransportAttestation | None) -> None:
        """Require a transport attestation the Telos port verifies."""
        if not isinstance(attestation, TransportAttestation):
            raise ClaimRefused("transport.unverified")
        try:
            decision = self._transport.verify(attestation)
        except Exception as error:  # noqa: BLE001 - a failing port is a denial
            raise ClaimRefused("transport.unverified") from error
        if not isinstance(decision, TransportDecision) or decision.verified is not True:
            raise ClaimRefused("transport.unverified")

    def _check_capability(self, request: ClaimRequest) -> Admission:
        """Ask the Phylax port, then re-check every binding of its decision."""
        if request.capability_proof is None:
            raise ClaimRefused("capability.missing")
        verification_started = time.monotonic()
        now = _capability_instant(self._clock())
        query = CapabilityQuery(
            proof=request.capability_proof,
            principal_id=request.principal,
            operation=request.operation,
            task_id=request.task_id,
            audience=self._audience,
            at=now,
        )
        try:
            decision = self._capability.verify(query)
        except Exception as error:  # noqa: BLE001 - a failing port is a denial
            raise ClaimRefused("capability.unverifiable") from error
        if not isinstance(decision, CapabilityDecision):
            raise ClaimRefused("capability.unverifiable")
        if decision.allowed is not True:
            code = decision.denial_code
            raise ClaimRefused(code if code in CAPABILITY_DENIAL_CODES else "capability.invalid")
        if decision.revoked:
            raise ClaimRefused("capability.revoked")
        if decision.principal_id != request.principal:
            raise ClaimRefused("capability.principal_mismatch")
        expires = _capability_instant(decision.expires_at)
        post_verify_now = _capability_instant(self._clock())
        if self._max_admission_age is not None and post_verify_now < now:
            raise ClaimRefused("capability.unverifiable")
        if post_verify_now >= expires:
            raise ClaimRefused("capability.expired")
        if (
            request.operation not in decision.operations
            or request.task_id not in decision.task_ids
            or decision.audience != self._audience
        ):
            raise ClaimRefused("capability.insufficient")
        return Admission(principal_id=request.principal, expires_at=expires, verified_at=post_verify_now,
                         max_age=self._max_admission_age, verified_monotonic=verification_started)


def _first_two_records(records: object) -> tuple[object, ...]:
    """Read at most two records from a resolver result; two already prove non-uniqueness.

    ``None`` is no record and an object exposing ``round_id`` is a single record; anything
    else is iterated lazily, so an unbounded iterator cannot stall the controller. Errors
    from iteration or attribute access propagate to the caller's boundary.
    """
    if records is None:
        return ()
    if not isinstance(records, (list, tuple)) and hasattr(records, "round_id"):
        return (records,)
    return tuple(islice(iter(records), 2))  # type: ignore[call-overload]


def _capability_instant(value: object) -> datetime:
    """Normalize aware timestamps before comparing instants across DST folds."""
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ClaimRefused("capability.unverifiable")
    try:
        if value.utcoffset() is not None:
            return value.astimezone(UTC)
    except (OverflowError, ValueError) as error:
        raise ClaimRefused("capability.unverifiable") from error
    raise ClaimRefused("capability.unverifiable")


def _hints(body: object) -> tuple[str, str | None]:
    """Return a safe operation label and principal hint for auditing a refused body."""
    if not isinstance(body, Mapping):
        return "unknown", None
    operation = body.get("operation")
    principal = body.get("principal")
    return (
        operation if operation in OPERATIONS else "unknown",
        principal if isinstance(principal, str) else None,
    )
