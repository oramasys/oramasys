"""C3a: Telos/Phylax ports, admission order and fail-closed deny paths (IC-3..IC-6, IC-10, IC-24, IC-25)."""
from __future__ import annotations

import json
import os
import sqlite3
import stat
from datetime import timedelta
from pathlib import Path

import pytest

from orama.orchestrator_controller.ports import (
    CapabilityDecision,
    CapabilityQuery,
    DenyAllCapabilityVerifier,
    DenyAllTransportVerifier,
    RoundRecord,
    RoundResolver,
)
from orama.orchestrator_controller.refusals import ClaimRefused
from orama.orchestrator_controller.service import ControllerService
from orama.orchestrator_controller.store import POLICY_VERSION, ControllerStore

from .doubles import ATTESTED, AUDIENCE, FixedDecisionVerifier, Grant, GrantTableVerifier, TransportDouble
from .support import ALL_TABLES, START, FakeClock, declare, open_store, raw, table_snapshot

ALL_OPS = frozenset({"claim", "renew", "complete", "release", "fail"})
PROOF = "proof-secret-material"


@pytest.fixture
def clock() -> FakeClock:
    """A fresh controllable clock."""
    return FakeClock()


@pytest.fixture
def store(tmp_path, clock) -> ControllerStore:
    """A store with one declared pure task."""
    opened = open_store(tmp_path, clock)
    declare(opened)
    yield opened
    opened.close()


@pytest.fixture
def grants() -> GrantTableVerifier:
    """A grant table where agent-a and agent-b may do everything on task-1 for an hour."""
    expires = START + timedelta(hours=1)
    return GrantTableVerifier({
        "agent-a": Grant(ALL_OPS, frozenset({"task-1"}), expires),
        "agent-b": Grant(ALL_OPS, frozenset({"task-1"}), expires, proof="proof-b"),
    })


def _service(store, clock, verifier, transport=None) -> ControllerService:
    """Compose a service with the given capability verifier and an accepting transport."""
    return ControllerService(
        store, audience=AUDIENCE, clock=clock,
        capability_verifier=verifier, transport_verifier=transport or TransportDouble(),
    )


def _refused(service: ControllerService, body: dict, transport=ATTESTED) -> ClaimRefused:
    """Submit ``body`` expecting a refusal and return it."""
    with pytest.raises(ClaimRefused) as caught:
        service.submit(body, transport=transport)
    return caught.value


def _audit_outcomes(store: ControllerStore) -> list[tuple[str, str, str]]:
    """Return (actor, action, outcome) for every audit row."""
    return [(row[2], row[3], row[4]) for row in store._read_all("audit")]


# --- defaults fail closed --------------------------------------------------------------------


def test_default_ports_deny_everything(store, clock) -> None:
    """With no adapters composed, every request is refused before any lookup."""
    service = ControllerService(store, audience=AUDIENCE, clock=clock)
    assert _refused(service, raw()).code == "transport.unverified"
    service = ControllerService(store, audience=AUDIENCE, clock=clock, transport_verifier=TransportDouble())
    assert _refused(service, raw()).code == "capability.unverifiable"
    assert isinstance(DenyAllCapabilityVerifier().verify(None), CapabilityDecision)  # type: ignore[arg-type]
    assert DenyAllTransportVerifier().verify(ATTESTED).verified is False


def test_success_path_through_both_ports(store, clock, grants) -> None:
    """A verified transport plus a covering capability reaches the store."""
    receipt = _service(store, clock, grants).submit(raw(), transport=ATTESTED)
    assert receipt.task_state == "claimed"
    (query,) = grants.calls
    assert (query.principal_id, query.operation, query.task_id, query.audience) == (
        "agent-a", "claim", "task-1", AUDIENCE,
    )


# --- transport (Telos) -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("transport", "attestation"),
    [(TransportDouble(), None), (TransportDouble(verified=False), ATTESTED),
     (TransportDouble(raises=True), ATTESTED)],
)
def test_unverified_transport_is_401(store, clock, grants, transport, attestation) -> None:
    """Missing, rejected or failing transport attestation refuses before capability."""
    refusal = _refused(_service(store, clock, grants, transport), raw(), transport=attestation)
    assert (refusal.code, refusal.status) == ("transport.unverified", 401)
    assert grants.calls == []


def test_ic6_verified_transport_alone_never_authorizes(store, clock) -> None:
    """IC-6: a verified channel (topology) without a capability is refused."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    refusal = _refused(_service(store, clock, GrantTableVerifier()), raw())
    assert (refusal.code, refusal.status) == ("capability.invalid", 401)
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


def test_ic6_capability_queries_carry_no_topology() -> None:
    """The Phylax port sees principal, operation, task, audience and time; no channel data."""
    assert set(CapabilityQuery.__dataclass_fields__) == {
        "proof", "principal_id", "operation", "task_id", "audience", "at",
    }


# --- capability (Phylax) ---------------------------------------------------------------------


def test_missing_proof_is_401(store, clock, grants) -> None:
    """IC-3: an absent proof refuses ``capability.missing`` without calling the verifier."""
    body = raw()
    del body["capability_proof"]
    assert _refused(_service(store, clock, grants), body).code == "capability.missing"
    assert grants.calls == []


def test_wrong_proof_is_401(store, clock, grants) -> None:
    """IC-3: an invalid proof refuses."""
    refusal = _refused(_service(store, clock, grants), raw(capability_proof="forged"))
    assert (refusal.code, refusal.status) == ("capability.invalid", 401)


def test_revoked_principal_is_401(store, clock, grants) -> None:
    """IC-3/section 10: a revoked principal fails closed."""
    grants.grants["agent-a"].revoked = True
    assert _refused(_service(store, clock, grants), raw()).code == "capability.revoked"


def test_expired_capability_is_401_even_if_the_adapter_allowed(store, clock, grants) -> None:
    """The controller re-checks expiry at its own clock."""
    clock.now = START + timedelta(hours=1)
    refusal = _refused(_service(store, clock, grants), raw())
    assert (refusal.code, refusal.status) == ("capability.expired", 401)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"operations": frozenset({"renew"})}, "capability.insufficient"),
        ({"task_ids": frozenset({"task-9"})}, "capability.insufficient"),
        ({"audience": "another-controller"}, "capability.insufficient"),
    ],
)
def test_insufficient_scope_is_403(store, clock, grants, change, code) -> None:
    """IC-4: the capability must bind operation, task scope and controller audience."""
    for key, value in change.items():
        setattr(grants.grants["agent-a"], key, value)
    refusal = _refused(_service(store, clock, grants), raw())
    assert (refusal.code, refusal.status) == (code, 403)


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        (RuntimeError("issuer down"), "capability.unverifiable"),
        (None, "capability.unverifiable"),
        (CapabilityDecision(allowed=False, denial_code="something.else"), "capability.invalid"),
        (CapabilityDecision(allowed=True, principal_id="agent-z", operations=ALL_OPS,
                            task_ids=frozenset({"task-1"}), audience=AUDIENCE,
                            expires_at=START + timedelta(hours=1)), "capability.principal_mismatch"),
        (CapabilityDecision(allowed=True, principal_id="agent-a", operations=ALL_OPS,
                            task_ids=frozenset({"task-1"}), audience=AUDIENCE,
                            expires_at=None), "capability.unverifiable"),
        (CapabilityDecision(allowed=True, principal_id="agent-a", operations=ALL_OPS,
                            task_ids=frozenset({"task-1"}), audience=AUDIENCE,
                            expires_at=START + timedelta(hours=1), revoked=True), "capability.revoked"),
    ],
)
def test_unusable_adapter_answers_fail_closed(store, clock, answer, code) -> None:
    """A raising, malformed or inconsistent adapter answer never admits a request."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    assert _refused(_service(store, clock, FixedDecisionVerifier(answer)), raw()).code == code
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


def test_ic4_capability_precedes_task_lookup(store, clock, grants, monkeypatch) -> None:
    """IC-4: an unauthorized request for an unknown task is 401, and the store is never reached."""
    calls: list[object] = []
    monkeypatch.setattr(store, "apply_admitted", lambda *args, **kwargs: calls.append(args))
    refusal = _refused(_service(store, clock, grants), raw(task_id="task-404", capability_proof="forged"))
    assert refusal.code == "capability.invalid" and calls == []


@pytest.mark.parametrize(
    ("projection", "value"),
    [("correlation_task_id", "task-9"), ("actor_principal_id", "agent-b")],
)
def test_ic28_projection_mismatch_precedes_capability(
    store, clock, grants, projection, value
) -> None:
    """IC-28: any projection mismatch is rejected before the capability port is asked."""
    before = table_snapshot(store, *ALL_TABLES)
    before_audit_rows = len(before["audit"])
    body = raw()
    body[projection] = value
    refusal = _refused(_service(store, clock, grants), body)
    assert refusal.code == "envelope.projection_mismatch"
    assert grants.calls == []
    after = table_snapshot(store, *ALL_TABLES)
    # The refusal audit row is intentional (IC-25); claim state itself must not move.
    assert all(after[name] == before[name] for name in ALL_TABLES if name != "audit")
    assert len(after["audit"]) == before_audit_rows + 1
    assert after["audit"][-1][4] == "refused:envelope.projection_mismatch"


# --- IC-28 round projection ------------------------------------------------------------------


class RoundResolverDouble:
    """A RoundResolver double returning a fixed sequence, with a call log."""

    def __init__(self, records: object) -> None:
        """Store the canonical records the resolver will return."""
        self.records = records
        self.calls: list[str] = []

    def resolve(self, round_ref: str) -> object:
        """Record the projection and return the configured canonical records."""
        self.calls.append(round_ref)
        return self.records


class FailingRoundResolver:
    """A RoundResolver double that fails closed."""

    def resolve(self, round_ref: str) -> list[RoundRecord]:
        """Refuse resolution with an internal error."""
        raise RuntimeError("round resolver unavailable")


def _round_service(store, clock, grants, resolver: RoundResolver) -> ControllerService:
    """Compose a service with a RoundResolver injected."""
    return ControllerService(
        store, audience=AUDIENCE, clock=clock,
        capability_verifier=grants, transport_verifier=TransportDouble(),
        round_resolver=resolver,
    )


def test_ic28_round_projection_requires_a_resolver(store, clock, grants) -> None:
    """IC-28: a round projection without a resolver refuses 400 before capability or lookup."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    refusal = _refused(_service(store, clock, grants), raw(correlation_round_ref="round-1"))
    assert (refusal.code, refusal.status) == ("round.resolver_absent", 400)
    assert grants.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


@pytest.mark.parametrize("records", [[], [RoundRecord("round-1"), RoundRecord("round-1")]])
def test_ic28_round_projection_requires_exactly_one_canonical_record(
    store, clock, grants, records,
) -> None:
    """IC-28: zero or many canonical round records refuse ``round.not_unique``."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    resolver = RoundResolverDouble(records)
    refusal = _refused(_round_service(store, clock, grants, resolver), raw(correlation_round_ref="round-1"))
    assert (refusal.code, refusal.status) == ("round.not_unique", 400)
    assert grants.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


def test_ic28_round_projection_must_equal_canonical_id(store, clock, grants) -> None:
    """IC-28: one canonical record whose id differs from the projection is a 400 mismatch."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    resolver = RoundResolverDouble([RoundRecord("round-other")])
    refusal = _refused(_round_service(store, clock, grants, resolver), raw(correlation_round_ref="round-1"))
    assert (refusal.code, refusal.status) == ("envelope.projection_mismatch", 400)
    assert grants.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


def test_ic28_round_resolution_failure_fails_closed(store, clock, grants) -> None:
    """IC-28: a resolver failure is a 400 refusal with no capability or store effect."""
    before = table_snapshot(store, "tasks", "leases", "idempotency")
    refusal = _refused(_round_service(store, clock, grants, FailingRoundResolver()),
                      raw(correlation_round_ref="round-1"))
    assert (refusal.code, refusal.status) == ("round.resolution_failed", 400)
    assert grants.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before


class RaisingRoundResolver:
    """A RoundResolver double that raises a configured exception from ``resolve``."""

    def __init__(self, error: BaseException) -> None:
        """Keep the exception to raise."""
        self.error = error

    def resolve(self, round_ref: str) -> object:
        """Raise the configured exception."""
        raise self.error


class _LazyFailure:
    """A resolver result that fails while it is iterated."""

    def __iter__(self):
        """Yield one record, then fail with a foreign refusal."""
        yield RoundRecord("round-1")
        raise ClaimRefused("task.already_claimed")


class _FailingAttribute:
    """A resolver result whose ``round_id`` raises on access."""

    @property
    def round_id(self) -> str:
        """Fail like a broken adapter object."""
        raise RuntimeError("broken record")


class _NoIter:
    """A resolver result that is neither a record nor iterable."""


class _Endless:
    """An unbounded resolver result that counts how many records were read."""

    def __init__(self) -> None:
        """Start with nothing read."""
        self.read = 0

    def __iter__(self):
        """Yield matching records forever."""
        while True:
            self.read += 1
            yield RoundRecord("round-1")


def _assert_round_refusal(store, grants, refusal, before_state, before_audit, code) -> None:
    """Assert public code, 400 status, audit row, and that nothing after the stage ran."""
    assert (refusal.code, refusal.status) == (code, 400)
    assert grants.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before_state
    assert _audit_outcomes(store)[len(before_audit):] == [("agent-a", "claim", f"refused:{code}")]


@pytest.mark.parametrize("make", [
    lambda: RaisingRoundResolver(ClaimRefused("task.already_claimed")),
    lambda: RaisingRoundResolver(ClaimRefused("capability.invalid")),
    lambda: RaisingRoundResolver(RuntimeError("boom")),
    lambda: RoundResolverDouble(_LazyFailure()),
    lambda: RoundResolverDouble(_FailingAttribute()),
    lambda: RoundResolverDouble(_NoIter()),
])
def test_ic28_every_resolver_failure_is_round_resolution_failed(store, clock, grants, make) -> None:
    """IC-28: any failure from the resolver or its result is ``round.resolution_failed``.

    A foreign refusal code must not blame a stage that never ran, in the response or the audit.
    """
    before_state = table_snapshot(store, "tasks", "leases", "idempotency")
    before_audit = _audit_outcomes(store)
    refusal = _refused(_round_service(store, clock, grants, make()), raw(correlation_round_ref="round-1"))
    _assert_round_refusal(store, grants, refusal, before_state, before_audit, "round.resolution_failed")
    assert refusal.__cause__ is not None


def test_ic28_lazy_failure_after_two_records_is_not_read(store, clock, grants) -> None:
    """IC-28: two records already prove non-uniqueness, so later iteration errors are not reached."""
    def records():
        """Yield two records, then fail if anything reads further."""
        yield RoundRecord("round-1")
        yield RoundRecord("round-1")
        raise RuntimeError("must not be read")

    refusal = _refused(_round_service(store, clock, grants, RoundResolverDouble(records())),
                      raw(correlation_round_ref="round-1"))
    assert refusal.code == "round.not_unique"


def test_ic28_unbounded_result_reads_only_what_proves_non_uniqueness(store, clock, grants) -> None:
    """IC-28: an endless result is refused ``round.not_unique`` after reading two records."""
    endless = _Endless()
    refusal = _refused(_round_service(store, clock, grants, RoundResolverDouble(endless)),
                      raw(correlation_round_ref="round-1"))
    assert refusal.code == "round.not_unique"
    assert endless.read == 2


@pytest.mark.parametrize("records", [[], [RoundRecord("round-1"), RoundRecord("round-1")]])
def test_ic28_round_lookup_waits_for_a_verified_transport(store, clock, grants, records) -> None:
    """IC-28: an unverified caller cannot probe round records; transport refuses first."""
    resolver = RoundResolverDouble(records)
    refusal = _refused(_round_service(store, clock, grants, resolver),
                      raw(correlation_round_ref="round-1"), transport=None)
    assert refusal.code == "transport.unverified"
    assert resolver.calls == []
    assert grants.calls == []


def test_ic28_round_projection_is_optional_when_absent(store, clock, grants) -> None:
    """IC-28: no round projection skips the resolver and still admits the claim."""
    resolver = RoundResolverDouble([RoundRecord("round-1")])
    receipt = _round_service(store, clock, grants, resolver).submit(raw(), transport=ATTESTED)
    assert receipt.task_state == "claimed"
    assert resolver.calls == []
    assert len(store._read_all("leases")) == 1


def test_ic28_round_projection_valid_passes_before_capability(store, clock, grants) -> None:
    """IC-28: a unique matching canonical record admits the claim after resolution."""
    resolver = RoundResolverDouble([RoundRecord("round-1")])
    receipt = _round_service(store, clock, grants, resolver).submit(
        raw(correlation_round_ref="round-1"), transport=ATTESTED
    )
    assert receipt.task_state == "claimed"
    assert resolver.calls == ["round-1"]
    assert len(store._read_all("leases")) == 1


# --- revocation during a lease ---------------------------------------------------------------


def test_revocation_mid_lease_blocks_completion(store, clock, grants) -> None:
    """Every lease operation re-verifies the capability: a revoked holder cannot complete."""
    service = _service(store, clock, grants)
    claim = service.submit(raw(), transport=ATTESTED)
    grants.grants["agent-a"].revoked = True
    body = raw("complete", lease_id=claim.lease_id, lease_token=claim.lease_token, expected_task_version=2)
    assert _refused(service, body).code == "capability.revoked"
    assert store.task("task-1").state == "claimed"


def test_revoked_principal_cannot_read_back_a_replay(store, clock, grants) -> None:
    """Replay passes the ports first: revocation also hides earlier receipts."""
    service = _service(store, clock, grants)
    service.submit(raw(), transport=ATTESTED)
    grants.grants["agent-a"].revoked = True
    assert _refused(service, raw()).code == "capability.revoked"


# --- IC-10 handoff ---------------------------------------------------------------------------


def test_ic10_successor_needs_its_own_capability(store, clock, grants) -> None:
    """IC-10: lineage names the prior holder but grants the successor nothing."""
    service = _service(store, clock, grants)
    claim = service.submit(raw(), transport=ATTESTED)
    service.submit(raw("release", lease_id=claim.lease_id, lease_token=claim.lease_token,
                       expected_task_version=2), transport=ATTESTED)
    lineage = {"on_behalf_of": "agent-a", "prior_agent": "agent-a", "takeover": True}
    handoff = raw(principal="agent-b", capability_proof="proof-b", expected_task_version=3,
                  idempotency_key="handoff", lineage=lineage)
    grants.grants["agent-b"].task_ids = frozenset({"task-9"})
    assert _refused(service, handoff).code == "capability.insufficient"
    grants.grants["agent-b"].task_ids = frozenset({"task-1"})
    receipt = service.submit(handoff, transport=ATTESTED)
    assert receipt.task_state == "claimed"
    audit = store._read_all("audit")[-1]
    assert json.loads(audit[5]) == lineage
    assert json.loads(store._read_all("outbox")[-1][3])["lineage"] == lineage


# --- IC-24 / IC-25 ---------------------------------------------------------------------------


def test_ic24_status_classes(store, clock, grants) -> None:
    """IC-24: 400 invalid, 401/403 unauthorized, 409 conflict; never a generic success."""
    service = _service(store, clock, grants)
    assert _refused(service, raw(schema_version="9")).status == 400
    assert _refused(service, raw(capability_proof="forged")).status == 401
    grants.grants["agent-a"].operations = frozenset({"renew"})
    assert _refused(service, raw()).status == 403
    grants.grants["agent-a"].operations = ALL_OPS
    assert _refused(service, raw(expected_task_version=5)).status == 409


def test_ic25_denials_are_audited_without_proof_material(tmp_path, store, clock, grants) -> None:
    """IC-25: every refusal is audited; no proof bytes reach any table or database file."""
    service = _service(store, clock, grants)
    secret = "forged-proof-material-0123"
    _refused(service, raw(capability_proof=secret))
    grants.grants["agent-a"].revoked = True
    _refused(service, raw(idempotency_key="k2"))
    _refused(service, raw(principal="not a principal"))
    _refused(service, raw(), transport=None)
    assert _audit_outcomes(store) == [
        ("agent-a", "claim", "refused:capability.invalid"),
        ("agent-a", "claim", "refused:capability.revoked"),
        ("unknown", "claim", "refused:envelope.invalid"),
        ("agent-a", "claim", "refused:transport.unverified"),
    ]
    blob = repr(table_snapshot(store, *ALL_TABLES))
    assert secret not in blob and PROOF not in blob
    for path in Path(tmp_path / "state").iterdir():
        data = path.read_bytes()
        assert secret.encode() not in data and PROOF.encode() not in data


def _contended_store(tmp_path, clock) -> ControllerStore:
    """A store whose writers give up on the SQLite lock after 50 ms."""
    store = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    declare(store)
    return store


def _hold_write_lock(tmp_path):
    """Open a second connection holding SQLite's write lock until it is rolled back."""
    blocker = sqlite3.connect(tmp_path / "state" / "c.db", isolation_level=None)
    blocker.execute("BEGIN IMMEDIATE")
    return blocker


def _spool_files(tmp_path) -> list[Path]:
    """Return the spooled refusal records next to the test store."""
    spool = tmp_path / "state" / "c.db.refusal-audit-spool"
    return sorted(spool.glob("event-*.json")) if spool.is_dir() else []


def test_ic25_refusal_under_write_contention_is_spooled_then_audited(tmp_path, clock, grants) -> None:
    """IC-25: a refusal made while the write lock is held is never dropped from the audit.

    The refusal keeps its own code; its audit record waits in a private spool and enters
    the audit table in the next write transaction, with no proof material anywhere.
    """
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    secret = "forged-proof-under-contention-0123"
    blocker = _hold_write_lock(tmp_path)
    try:
        refusal = _refused(service, raw(capability_proof=secret))
        assert (refusal.code, refusal.status) == ("capability.invalid", 401)
        assert _audit_outcomes(store) == []
        spooled = _spool_files(tmp_path)
        assert len(spooled) == 1
        if os.name == "posix":
            assert stat.S_IMODE(spooled[0].stat().st_mode) == 0o600
            assert stat.S_IMODE(spooled[0].parent.stat().st_mode) == 0o700
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    _refused(service, raw(capability_proof=secret, idempotency_key="k2"))
    assert _audit_outcomes(store) == [("agent-a", "claim", "refused:capability.invalid")] * 2
    assert _spool_files(tmp_path) == []
    blob = repr(table_snapshot(store, *ALL_TABLES))
    assert secret not in blob and PROOF not in blob
    for path in Path(tmp_path / "state").rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes()
    store.close()


def test_ic25_spooled_refusal_is_audited_when_the_store_reopens(tmp_path, clock, grants) -> None:
    """IC-25: a spooled refusal survives a restart and is drained when the store opens."""
    store = _contended_store(tmp_path, clock)
    blocker = _hold_write_lock(tmp_path)
    try:
        _refused(_service(store, clock, grants), raw(capability_proof="forged-reopen"))
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    store.close()
    reopened = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    assert _audit_outcomes(reopened) == [("agent-a", "claim", "refused:capability.invalid")]
    assert _spool_files(tmp_path) == []
    reopened.close()


def test_ic25_replayed_spool_record_is_not_audited_twice(tmp_path, clock, grants) -> None:
    """IC-25: a spool file left by a crash after commit is ignored by its unique event id."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    blocker = _hold_write_lock(tmp_path)
    try:
        _refused(service, raw(capability_proof="forged-replay"))
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    (spooled,) = _spool_files(tmp_path)
    saved = spooled.read_bytes()
    _refused(service, raw(capability_proof="forged-replay", idempotency_key="k2"))
    spooled.write_bytes(saved)
    _refused(service, raw(capability_proof="forged-replay", idempotency_key="k3"))
    assert len(_audit_outcomes(store)) == 3
    assert _spool_files(tmp_path) == []
    store.close()


def test_ic25_refusal_that_cannot_be_spooled_is_a_determinate_busy(tmp_path, clock, grants) -> None:
    """IC-25: if the audit record can be neither written nor spooled, the caller gets 503."""
    store = _contended_store(tmp_path, clock)
    (tmp_path / "state" / "c.db.refusal-audit-spool").write_text("not a directory", encoding="utf-8")
    blocker = _hold_write_lock(tmp_path)
    try:
        refusal = _refused(_service(store, clock, grants), raw(capability_proof="forged-nospool"))
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert (refusal.code, refusal.status) == ("controller.busy", 503)
    store.close()


def test_ic25_spool_from_another_store_is_never_imported(tmp_path, clock, grants) -> None:
    """IC-25: a spooled record carries its store id, so a new store at the same path ignores it.

    This is the C3d quarantine case: the original store moves aside and an empty store is
    created under the live name. Records left in the spool must not enter the new store.
    """
    store = _contended_store(tmp_path, clock)
    blocker = _hold_write_lock(tmp_path)
    try:
        _refused(_service(store, clock, grants), raw(capability_proof="forged-quarantine"))
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    store.close()
    for name in ("c.db", "c.db-wal", "c.db-shm"):
        live = tmp_path / "state" / name
        if live.exists():
            live.rename(tmp_path / "state" / f"quarantined-{name}")
    fresh = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    assert _audit_outcomes(fresh) == []
    assert len(_spool_files(tmp_path)) == 1
    fresh.close()


def test_ic25_malformed_spool_record_is_kept_and_does_not_block_writes(tmp_path, clock, grants) -> None:
    """IC-25: an unreadable spool record stays for review and never blocks a transaction."""
    store = _contended_store(tmp_path, clock)
    spool = tmp_path / "state" / "c.db.refusal-audit-spool"
    spool.mkdir(mode=0o700)
    bad = spool / f"event-{'0' * 32}.json"
    bad.write_text('{"event_id": "event-zz"}', encoding="utf-8")
    _refused(_service(store, clock, grants), raw(capability_proof="forged-bad"))
    assert _audit_outcomes(store) == [("agent-a", "claim", "refused:capability.invalid")]
    assert bad.exists()
    store.close()


def _spool_record(store: ControllerStore, tmp_path, suffix: str, **override: object) -> Path:
    """Write one well-formed spool record for ``store`` (with ``override`` fields) and return it."""
    (owner,) = store._db.execute("SELECT value FROM controller_meta WHERE key = 'store_id'").fetchone()
    event_id = f"event-{suffix * 32}"
    record = {"store_id": owner, "event_id": event_id, "actor": "agent-a", "action": "claim",
              "outcome": "refused:capability.invalid", "policy_version": POLICY_VERSION,
              "occurred_at": 1}
    record.update(override)
    spool = tmp_path / "state" / "c.db.refusal-audit-spool"
    spool.mkdir(mode=0o700, exist_ok=True)
    path = spool / f"{event_id}.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def _malformed_spool_files(store, tmp_path) -> list[Path]:
    """Write malformed spool records that once raised or might raise; return their paths."""
    paths = [
        _spool_record(store, tmp_path, "a", occurred_at=2**63),
        _spool_record(store, tmp_path, "b", occurred_at=2**200),
        _spool_record(store, tmp_path, "c", actor=["nested"]),
        _spool_record(store, tmp_path, "d", outcome={"x": 1}),
    ]
    deep = paths[0].with_name(f"event-{'e' * 32}.json")
    deep.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    nested_value = paths[0].with_name(f"event-{'f' * 32}.json")
    nested_value.write_text('{"store_id":' + "[" * 1500 + "]" * 1500 + "}", encoding="utf-8")
    oversized = paths[0].with_name(f"event-{'9' * 32}.json")
    oversized.write_text(" " * 5000, encoding="utf-8")
    return [*paths, deep, nested_value, oversized]


def test_ic25_malformed_spool_files_never_block_writes_or_reopen(tmp_path, clock, grants) -> None:
    """IC-25: out-of-range, mistyped, deep or oversized spool files are left alone and block nothing.

    A valid record beside them still drains; no audit row is made from a malformed one.
    """
    store = _contended_store(tmp_path, clock)
    bad = _malformed_spool_files(store, tmp_path)
    good = _spool_record(store, tmp_path, "1", occurred_at=7)
    _refused(_service(store, clock, grants), raw(capability_proof="forged-after-bad"))
    assert [row[7] for row in store._read_all("audit")].count(7) == 1
    assert len(store._read_all("audit")) == 2
    assert not good.exists()
    assert all(path.exists() for path in bad)
    store.close()
    reopened = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    assert len(reopened._read_all("audit")) == 2
    assert all(path.exists() for path in bad)
    reopened.close()


def test_ic25_recursion_error_while_decoding_a_spool_file_is_malformed(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """IC-25: a decoder that hits the recursion limit (older Pythons) leaves the file for review."""
    store = _contended_store(tmp_path, clock)
    path = _spool_record(store, tmp_path, "2")

    def too_deep(text: str) -> object:
        """Fail like a JSON decoder on deeply nested input."""
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("orama.orchestrator_controller.store.json.loads", too_deep)
    _refused(_service(store, clock, grants), raw(capability_proof="forged-deep"))
    assert len(store._read_all("audit")) == 1
    assert path.exists()
    store.close()


def test_ic25_spool_occurred_at_accepts_the_sqlite_integer_maximum(tmp_path, clock, grants) -> None:
    """IC-25: ``occurred_at`` of exactly 2**63-1 drains; one more is left for review."""
    store = _contended_store(tmp_path, clock)
    edge = _spool_record(store, tmp_path, "3", occurred_at=2**63 - 1)
    over = _spool_record(store, tmp_path, "4", occurred_at=2**63)
    _refused(_service(store, clock, grants), raw(capability_proof="forged-edge"))
    assert 2**63 - 1 in [row[7] for row in store._read_all("audit")]
    assert not edge.exists()
    assert over.exists()
    store.close()


def test_refusal_messages_carry_only_the_code(store, clock, grants) -> None:
    """A refusal's text is its code; no request content travels with it."""
    refusal = _refused(_service(store, clock, grants), raw(capability_proof="forged-xyz"))
    assert str(refusal) == "capability.invalid"


def test_service_requires_an_opaque_audience(store, clock) -> None:
    """The controller audience is an opaque identifier."""
    with pytest.raises(ValueError):
        ControllerService(store, audience="/controller", clock=clock)
