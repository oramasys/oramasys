"""Real producer signatures exercise the explicitly refreshed, non-serving adapter."""
from __future__ import annotations

import importlib.util
import json
import logging
import sqlite3
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from nacl.bindings import crypto_sign_seed_keypair

from orama.graph.dispatch_attempts import SqliteAttemptStore
from phylax import dispatch_wire as wire
from phylax.dispatch_permit_store import SqliteDispatchPermitStore
from phylax.dispatch_retention import RetainedEventFeed, RetentionLedger
from phylax.revocation_publication import build_state, sign_state_body

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("r3_feed_adapter", ROOT / "scripts/revocation_feed_adapter.py")
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MODULE

NOW = datetime(2026, 11, 2, 4, tzinfo=UTC)
ISSUER = "issuer-1"
SEED = b"1" * 32
PUBLIC = crypto_sign_seed_keypair(SEED)[0]
SignedFeed = tuple[bytes, list[dict[str, Any]]]
World = tuple[
    SqliteDispatchPermitStore, SqliteAttemptStore, list[datetime],
    dict[tuple[str, str], bytes], Callable[..., Any], Callable[..., SignedFeed],
]


class Signer:
    """Produce real domain-separated signatures with a deterministic test seed."""

    def active_key_id(self) -> str:
        """Return the issuer's test key identifier."""
        return "key-1"

    def sign_event(self, key_id: str, digest: str) -> str:
        """Sign an event through the producer public primitive."""
        return wire.sign_event(SEED, digest)

    def sign_state(self, key_id: str, body: Mapping[str, object]) -> str:
        """Sign a summary through the producer public primitive."""
        return sign_state_body(SEED, body)


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    """Compose real stores with mutable trusted time and issuer-scoped keys."""
    SPEC.loader.exec_module(MODULE)
    producer = SqliteDispatchPermitStore(tmp_path / "producer.db")
    feed = RetainedEventFeed(producer, RetentionLedger(tmp_path / "retention.db"))
    store = SqliteAttemptStore(tmp_path / "attempts.db")
    time = [NOW]
    keys = {(ISSUER, "key-1"): PUBLIC}

    def adapter(**kwargs: Any) -> Any:
        """Open an unavailable instance over the world's durable cache."""
        return MODULE.RevocationFeedAdapter(
            tmp_path / "cache.db", store=store, issuer_id=ISSUER,
            public_key_for=lambda issuer, key: keys.get((issuer, key)),
            clock=lambda: time[0], **kwargs,
        )

    def signed(at: datetime | None = None, head: int | None = None) -> SignedFeed:
        """Build a real producer state and complete feed at a selected head."""
        head = producer.current_counter() if head is None else head
        return (build_state(feed, issuer_id=ISSUER, head_version=head,
                            signer=Signer(), now=at or time[0]),
                feed.events(1, head) if head else [])

    yield producer, store, time, keys, adapter, signed
    store.close()


def resign(raw: bytes, **changes: Any) -> bytes:
    """Create an issuer-signed but potentially inconsistent adversarial summary."""
    doc = json.loads(raw)
    doc["body"].update(changes)
    doc["signature"] = sign_state_body(SEED, doc["body"])
    return wire.canonical_bytes(doc)


def unavailable(lookup: Any, grant_id: str = "safe", issuer_id: str = ISSUER) -> None:
    """Assert that a lookup denies safely without claiming a revocation was confirmed."""
    with pytest.raises(MODULE.RevocationUnavailable):
        lookup.revoked(grant_id, issuer_id)


def test_observation_samples_clock_after_acquiring_the_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A waiting observer records lock-time time rather than a stale pre-lock sample."""
    from contextlib import contextmanager

    _, _, time, _, adapter, _ = world
    lookup = adapter()
    transaction = lookup._transaction

    @contextmanager
    def delayed_transaction() -> Iterator[sqlite3.Connection]:
        """Model waiting for an earlier writer before obtaining this writer's lock."""
        time[0] += timedelta(seconds=1)
        with transaction() as database:
            database.execute("INSERT INTO observed_clock VALUES (1, ?)",
                             (wire.timestamp(time[0]),))
            yield database

    monkeypatch.setattr(lookup, "_transaction", delayed_transaction)
    assert lookup._observe_time() == NOW + timedelta(seconds=1)


@pytest.mark.parametrize("concurrent_observation", [True, False])
def test_refresh_resamples_clock_after_copy_before_cache_lock(
    world: World, monkeypatch: pytest.MonkeyPatch, concurrent_observation: bool,
) -> None:
    """A later writer is accepted, while a real within-refresh rollback is refused."""
    _, _, time, _, adapter, signed = world
    lookup, observer = adapter(), adapter()
    raw, events = signed()
    copy_feed = lookup._copy_feed

    def interleaved_copy(value: Any) -> tuple[list[dict[str, Any]], bytes]:
        """Move time after the first observation and optionally record it elsewhere."""
        result = copy_feed(value)
        time[0] += timedelta(seconds=1 if concurrent_observation else -1)
        if concurrent_observation:
            observer._observe_time()
        monkeypatch.setattr(lookup, "_copy_feed", copy_feed)
        return result

    monkeypatch.setattr(lookup, "_copy_feed", interleaved_copy)
    if concurrent_observation:
        lookup.refresh(raw, events)
        assert lookup.revoked("safe", ISSUER) is False
    else:
        with pytest.raises(ValueError, match="clock rollback"):
            lookup.refresh(raw, events)
        unavailable(lookup)


def test_explicit_refresh_restart_and_existing_store_ack(world: World) -> None:
    """Require explicit refresh on restart while reusing existing store facts."""
    producer, store, _, _, adapter, signed = world
    a = adapter()
    unavailable(a)
    producer.append_revocation("grant", "bad", signer=Signer())
    assert a.refresh(*signed()) is None
    assert store.acked_through(ISSUER) == 1
    assert store.authority_facts(ISSUER)["revocations"] == [(1, "grant", "bad")]
    assert a.revoked("safe", ISSUER) is False
    assert a.revoked(grant_id="bad", issuer_id=ISSUER) is True
    restarted = adapter()
    unavailable(restarted)
    restarted.refresh(*signed())
    assert restarted.revoked("safe", ISSUER) is False


@pytest.mark.parametrize("damage", ["gap", "head", "summary", "state_signature", "event_signature", "event_body", "genesis"])
def test_verify_everything_before_ingestion(world: World, damage: str) -> None:
    """Refuse incomplete or tampered input before any acknowledgement."""
    producer, store, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    producer.append_revocation("grant", "worse", signer=Signer())
    raw, events = signed()
    if damage == "gap":
        events = events[1:]
    elif damage == "head":
        events = events[:1]
    elif damage == "summary":
        raw = resign(raw, revoked_grants=[])
    elif damage == "state_signature":
        doc = json.loads(raw)
        doc["body"]["revoked_grants"] = []
        raw = wire.canonical_bytes(doc)
    elif damage == "event_signature":
        events[-1]["signature"] = wire.sign_event(b"2" * 32, events[-1]["event_digest"])
    elif damage == "event_body":
        events[-1]["body"]["subject_id"] = "tampered"
    else:
        raw = resign(raw, head_version=0, revoked_grants=[])
        events = []
    a = adapter()
    with pytest.raises(Exception):
        a.refresh(raw, events)
    assert store.acked_through(ISSUER) == 0
    unavailable(a)


@pytest.mark.parametrize("kind", ["head_rollback", "same_head_fork", "extension_fork", "time_rollback"])
def test_durable_antirollback_after_restart(world: World, kind: str) -> None:
    """Reject signed head/time rollback and both fork shapes after restart."""
    producer, store, time, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    old = signed()
    time[0] += timedelta(seconds=2)
    producer.append_revocation("grant", "worse", signer=Signer())
    current = signed()
    adapter().refresh(*current)
    if kind == "head_rollback":
        candidate = old
    elif kind == "time_rollback":
        candidate = signed(at=NOW)
    else:
        events = deepcopy(current[1])
        events[0]["body"]["subject_id"] = "forked"
        if kind == "extension_fork":
            producer.append_revocation("grant", "third", signer=Signer())
            events.append(signed()[1][-1])
        previous = wire.GENESIS_EVENT_DIGEST
        for e in events:
            e["previous_event_digest"] = previous
            e["event_digest"] = wire.event_digest(e["version"], e["kind"], e["body"], previous)
            e["signature"] = wire.sign_event(SEED, e["event_digest"])
            previous = e["event_digest"]
        raw = resign(current[0], head_version=len(events), head_event_digest=previous,
                     revoked_grants=sorted(e["body"]["subject_id"] for e in events))
        candidate = raw, events
    a = adapter()
    with pytest.raises(Exception):
        a.refresh(*candidate)
    assert store.acked_through(ISSUER) == 2
    unavailable(a)


def test_stale_reread_restart_and_clock_rollback(world: World) -> None:
    """Never revive expired state by rereading, restarting or reversing time."""
    _, _, time, _, adapter, signed = world
    original = signed()
    a = adapter()
    a.refresh(*original)
    assert a.revoked("safe", ISSUER) is False
    time[0] += timedelta(seconds=61)
    unavailable(a)
    with pytest.raises(Exception):
        adapter().refresh(*original)
    time[0] = NOW
    with pytest.raises(Exception):
        adapter().refresh(*original)
    unavailable(a)


def test_issuer_scope_and_trust_rechecked(world: World) -> None:
    """Scope colliding key identifiers and recheck current trust on lookup."""
    _, store, _, keys, adapter, signed = world
    a = adapter()
    raw, events = signed()
    # A key authorized only for another issuer is not this issuer's authority.
    keys.clear()
    keys[("issuer-2", "key-1")] = PUBLIC
    with pytest.raises(Exception):
        a.refresh(raw, events)
    assert store.acked_through(ISSUER) == 0
    keys[(ISSUER, "key-1")] = PUBLIC
    a.refresh(raw, events)
    assert a.revoked("safe", "issuer-2") is True
    assert a.revoked("safe", ISSUER) is False
    keys.pop((ISSUER, "key-1"))
    unavailable(a)


@pytest.mark.parametrize("approval,expected", [(None, True), ("revoked-approval", True), ("other", False), ("", False)])
def test_only_trusted_callback_supplies_approval(
    world: World, approval: str | None, expected: bool,
) -> None:
    """Use only explicit trusted references and keep None undeclared."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("approval", "revoked-approval", signer=Signer())
    seen: list[tuple[str, str]] = []

    def trusted(grant: str, issuer: str) -> str | None:
        """Return the caller's trusted approval binding."""
        seen.append((grant, issuer))
        return approval

    a = adapter(approval_ref_for=trusted)
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is expected
    assert seen == [("safe", ISSUER)]
    undeclared = adapter()
    undeclared.refresh(*signed())
    assert undeclared.revoked("safe", ISSUER) is True


def test_cascade_and_issuer_revocation(world: World) -> None:
    """Apply producer cascade and issuer-denial semantics without new authority."""
    producer, _, _, _, adapter, signed = world
    producer.append_cascade("approval-1", ["listed"], 1, signer=Signer())
    a = adapter()
    a.refresh(*signed())
    assert a.revoked("listed", ISSUER) is True
    assert a.revoked("safe", ISSUER) is False
    producer.append_revocation("issuer", ISSUER, signer=Signer())
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is True


@pytest.mark.parametrize("after_ack", [False, True])
def test_ingestion_failure_never_publishes_freshness(
    world: World, monkeypatch: pytest.MonkeyPatch, after_ack: bool,
) -> None:
    """Fail closed on either side of the store acknowledgement commit."""
    producer, store, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    original = store.ingest_events

    def fail(*args: Any) -> None:
        """Inject failure before or after the real acknowledgement."""
        if after_ack:
            original(*args)
        raise OSError("simulated crash around acknowledgement")

    a = adapter()
    monkeypatch.setattr(store, "ingest_events", fail)
    with pytest.raises(OSError):
        a.refresh(*signed())
    assert store.acked_through(ISSUER) == int(after_ack)
    unavailable(a)
    unavailable(adapter())
    monkeypatch.setattr(store, "ingest_events", original)
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is False


def test_cache_commit_failure_leaves_only_ack_ahead(world: World) -> None:
    """Preserve store denials when a SQLite trigger aborts cache publication."""
    producer, store, _, _, adapter, signed = world
    a = adapter()
    producer.append_revocation("grant", "bad", signer=Signer())
    with sqlite3.connect(a.cache_path) as db:
        db.execute("CREATE TRIGGER fail_cache BEFORE INSERT ON verified_snapshot "
                   "BEGIN SELECT RAISE(ABORT, 'disk failure'); END")
    with pytest.raises(sqlite3.DatabaseError):
        a.refresh(*signed())
    assert store.acked_through(ISSUER) == 1
    unavailable(a)
    with sqlite3.connect(a.cache_path) as db:
        assert db.execute("SELECT COUNT(*) FROM verified_snapshot").fetchone()[0] == 0
        db.execute("DROP TRIGGER fail_cache")
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is False


def test_bounds_and_cache_tamper_fail_closed(world: World) -> None:
    """Bound both feed dimensions and refuse corrupted cached state."""
    producer, store, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    producer.append_revocation("grant", "worse", signer=Signer())
    a = adapter(max_events=1)
    with pytest.raises(ValueError):
        a.refresh(*signed())
    assert store.acked_through(ISSUER) == 0
    a = adapter(max_feed_bytes=10)
    with pytest.raises(ValueError):
        a.refresh(*signed())
    a = adapter()
    a.refresh(*signed())
    with sqlite3.connect(a.cache_path) as db:
        db.execute("UPDATE verified_snapshot SET raw_state = ?", (b"{}",))
    unavailable(a)
    with pytest.raises(Exception):
        adapter().refresh(*signed())


def test_lookup_logs_only_the_failure_class_for_an_unsafe_cache(
    world: World, caplog: pytest.LogCaptureFixture,
) -> None:
    """Operators can distinguish cache failures without logging grant-bearing error text."""
    _, _, _, _, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    with sqlite3.connect(a.cache_path) as db:
        db.execute("UPDATE verified_snapshot SET raw_state = ?", (b"not-json secret-grant-id",))
    with caplog.at_level(logging.WARNING, logger=MODULE.__name__):
        unavailable(a)
    messages = [record.getMessage() for record in caplog.records]
    assert any("PublicationRefused" in message for message in messages)
    assert all("secret-grant-id" not in message for message in messages)


def test_lookup_is_safe_inside_attempt_store_lock(world: World) -> None:
    """Read revocations without recursively acquiring the store lock."""
    _, store, _, _, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    with store._lock:
        assert a.revoked("safe", ISSUER) is False


def test_empty_feed_still_obeys_byte_bound(world: World) -> None:
    """Count JSON container bytes even for a genesis snapshot."""
    _, store, _, _, adapter, signed = world
    with pytest.raises(ValueError):
        adapter(max_feed_bytes=1).refresh(*signed())
    assert store.acked_through(ISSUER) == 0


def test_read_lock_contention_and_serialized_refreshes(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Serialize writers and bound read contention inside a store transaction."""
    producer, store, _, _, adapter, signed = world
    first, second, reader = adapter(), adapter(), adapter()
    initial = signed()
    first.refresh(*initial)
    reader.refresh(*initial)
    producer.append_revocation("grant", "bad", signer=Signer())
    advanced = signed()
    entered, release = threading.Event(), threading.Event()
    original = store.ingest_events
    errors: list[BaseException] = []

    def paused(*args: Any) -> None:
        """Hold refresh between verification and acknowledgement."""
        entered.set()
        assert release.wait(3)
        original(*args)

    def refresh() -> None:
        """Capture background test-thread failures for the main assertion."""
        try:
            first.refresh(*advanced)
        except BaseException as error:
            errors.append(error)

    monkeypatch.setattr(store, "ingest_events", paused)
    thread = threading.Thread(target=refresh)
    thread.start()
    try:
        assert entered.wait(3)
        # Competing refresh cannot publish its old head over an in-flight newer one.
        with pytest.raises(sqlite3.OperationalError):
            second.refresh(*initial)
        unavailable(first)
        with store._lock:
            unavailable(reader)
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive()
    assert not errors
    monkeypatch.setattr(store, "ingest_events", original)
    with pytest.raises(ValueError):
        second.refresh(*initial)
    assert store.acked_through(ISSUER) == 1
    assert first.revoked("safe", ISSUER) is False


def test_hard_process_exit_after_ack_before_cache_commit(world: World) -> None:
    """Recover durable denials but not freshness after a hard process exit."""
    producer, store, _, _, adapter, signed = world
    a = adapter()
    initial = signed()
    producer.append_revocation("grant", "bad", signer=Signer())
    raw, events = signed()
    child = r'''
import importlib.util, json, os, sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from orama.graph.dispatch_attempts import SqliteAttemptStore
from phylax import dispatch_wire as wire
from nacl.bindings import crypto_sign_seed_keypair
spec = importlib.util.spec_from_file_location("child_adapter", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
cache = Path(sys.argv[2])
store = SqliteAttemptStore(cache.parent / "attempts.db")
ingest = store.ingest_events
def crash(*args: Any) -> None:
    """Terminate without stack unwinding immediately after event acknowledgement."""
    ingest(*args)
    os._exit(73)
store.ingest_events = crash
a = module.RevocationFeedAdapter(cache, store=store, issuer_id="issuer-1",
    public_key_for=lambda issuer, key: crypto_sign_seed_keypair(b"1" * 32)[0],
    clock=lambda: datetime(2026, 11, 2, 4, tzinfo=UTC))
document, events = json.load(sys.stdin)
a.refresh(wire.canonical_bytes(document), events)
'''
    result = subprocess.run(
        [sys.executable, "-c", child, str(SPEC.origin), str(a.cache_path)],
        input=json.dumps([json.loads(raw), events]), text=True, capture_output=True, timeout=10,
    )
    assert result.returncode == 73, result.stderr
    assert store.acked_through(ISSUER) == 1
    assert store.authority_facts(ISSUER)["revocations"] == [(1, "grant", "bad")]
    restarted = adapter()
    unavailable(restarted)
    with pytest.raises(ValueError):
        restarted.refresh(*initial)
    restarted.refresh(raw, events)
    assert restarted.revoked("safe", ISSUER) is False


def test_callback_error_and_missing_ack_are_unavailable(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deny on failed trusted reads or an ingestion that fails to advance ack."""
    producer, store, _, _, adapter, signed = world

    def broken(*args: Any) -> None:
        """Simulate an unavailable trusted approval view."""
        raise OSError("trusted view unavailable")

    a = adapter(approval_ref_for=broken)
    a.refresh(*signed())
    unavailable(a)
    producer.append_revocation("grant", "bad", signer=Signer())
    monkeypatch.setattr(store, "ingest_events", lambda *args: None)
    with pytest.raises(ValueError):
        a.refresh(*signed())
    unavailable(a)
    assert store.acked_through(ISSUER) == 0


@pytest.mark.parametrize("ref", [" ", "bad ref", "\t", "x" * (wire.MAX_IDENTIFIER_BYTES + 1)])
def test_malformed_trusted_approval_reference_denies(world: World, ref: str) -> None:
    """Reject nonempty approval references outside the producer identifier contract."""
    _, _, _, _, adapter, signed = world
    a = adapter(approval_ref_for=lambda *_: ref)
    a.refresh(*signed())
    unavailable(a)


@pytest.mark.parametrize("seconds", [-1, 61])
def test_refresh_rechecks_clock_after_ingestion(
    world: World, monkeypatch: pytest.MonkeyPatch, seconds: int,
) -> None:
    """Refuse refresh if verification spans a clock regression or expiration."""
    _, store, time, _, adapter, signed = world
    a = adapter()
    original = store.ingest_events

    def move_clock(*args: Any) -> None:
        """Move trusted time after real event acknowledgement."""
        original(*args)
        time[0] += timedelta(seconds=seconds)

    monkeypatch.setattr(store, "ingest_events", move_clock)
    with pytest.raises(ValueError):
        a.refresh(*signed())
    unavailable(a)
    with sqlite3.connect(a.cache_path) as db:
        assert db.execute("SELECT COUNT(*) FROM verified_snapshot").fetchone()[0] == 0
    if seconds > 0:
        time[0] = NOW
        monkeypatch.setattr(store, "ingest_events", original)
        with pytest.raises(ValueError):
            adapter().refresh(*signed())


@pytest.mark.parametrize("seconds", [-1, 61])
def test_lookup_rechecks_clock_after_trusted_callback(world: World, seconds: int) -> None:
    """Recheck time after the approval callback and persist observed expiry."""
    _, _, time, _, adapter, signed = world

    def move_clock(*args: Any) -> str:
        """Move time while supplying an otherwise valid approval reference."""
        time[0] += timedelta(seconds=seconds)
        return ""

    a = adapter(approval_ref_for=move_clock)
    original = signed()
    a.refresh(*original)
    unavailable(a)
    if seconds > 0:
        time[0] = NOW
        with pytest.raises(ValueError):
            adapter().refresh(*original)


# ---------------------------------------------------------------------------
# C6: trust-and-byte-aware verified-snapshot reuse (2026-11-06)
# ---------------------------------------------------------------------------


def counted(lookup: Any, monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Count full signature/chain replays performed by one adapter instance."""
    calls: list[int] = []
    original = lookup._verify

    def verify(*args: Any) -> Any:
        """Record a full replay before delegating to the real verification."""
        calls.append(1)
        return original(*args)

    monkeypatch.setattr(lookup, "_verify", verify)
    return calls


def test_unchanged_bytes_and_trust_reuse_verification_without_replay(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Identical cached bytes under identical current trust skip the full chain replay."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    a = adapter()
    a.refresh(*signed())
    replays = counted(a, monkeypatch)
    for _ in range(3):
        assert a.revoked("safe", ISSUER) is False
        assert a.revoked("bad", ISSUER) is True
    assert replays == []


@pytest.mark.parametrize("change", ["retired", "replaced", "resolver_error"])
def test_key_retirement_after_snapshot_write_invalidates_reuse(
    world: World, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    """Trust removal or replacement without any byte change must not revive the snapshot."""
    _, _, _, keys, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is False
    if change == "retired":
        keys.pop((ISSUER, "key-1"))
    elif change == "replaced":
        keys[(ISSUER, "key-1")] = crypto_sign_seed_keypair(b"2" * 32)[0]
    else:
        def broken(issuer: str, key: str) -> bytes | None:
            """Simulate an unavailable trusted key registry."""
            raise OSError("registry unavailable")

        monkeypatch.setattr(a._keys, "_public_key_for", broken)
    unavailable(a)
    unavailable(a)
    if change != "resolver_error":
        keys[(ISSUER, "key-1")] = PUBLIC
        # Restored trust reverifies the unchanged bytes rather than trusting a memo.
        assert a.revoked("safe", ISSUER) is False


def test_retired_key_snapshot_is_not_revived_by_restart(world: World) -> None:
    """A restarted instance cannot reload or refresh a snapshot signed by a retired key."""
    _, store, _, keys, adapter, signed = world
    original = signed()
    adapter().refresh(*original)
    keys.pop((ISSUER, "key-1"))
    restarted = adapter()
    unavailable(restarted)
    with pytest.raises(Exception):
        restarted.refresh(*original)
    unavailable(restarted)
    assert store.acked_through(ISSUER) == 0


@pytest.mark.parametrize("damage", [
    "state_truncated", "state_extended", "state_byte_flip", "feed_truncated",
    "feed_extended", "feed_byte_flip", "state_other_head", "feed_other_head", "state_resigned_digest",
])
def test_cached_byte_tamper_after_warm_lookup_fails_closed(
    world: World, damage: str,
) -> None:
    """Any change to cached bytes, length, digest or head is reverified and refused."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    shorter = signed()
    producer.append_revocation("grant", "worse", signer=Signer())
    raw, events = signed()
    a = adapter()
    a.refresh(raw, events)
    assert a.revoked("safe", ISSUER) is False
    with sqlite3.connect(a.cache_path) as db:
        state, feed = db.execute("SELECT raw_state, feed FROM verified_snapshot").fetchone()
        if damage == "state_truncated":
            state = state[:-1]
        elif damage == "state_extended":
            state = state + b" "
        elif damage == "state_byte_flip":
            index = state.index(b'"worse"') + 1
            state = state[:index] + b"W" + state[index + 1:]
        elif damage == "feed_truncated":
            feed = feed[:-1]
        elif damage == "feed_extended":
            feed = feed + b" "
        elif damage == "feed_byte_flip":
            index = feed.index(b'"worse"') + 1
            feed = feed[:index] + b"W" + feed[index + 1:]
        elif damage == "state_other_head":
            state = shorter[0]
        elif damage == "feed_other_head":
            feed = b"[" + b",".join(wire.canonical_bytes(e) for e in shorter[1]) + b"]"
        else:
            state = resign(state, head_event_digest="sha256:" + "0" * 64)
        db.execute("UPDATE verified_snapshot SET raw_state = ?, feed = ?", (state, feed))
    unavailable(a)
    unavailable(a, "bad")


def test_cross_process_writer_replaces_reused_snapshot(world: World) -> None:
    """A newer snapshot written by another instance is read, never the reused older one."""
    producer, _, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    assert reader.revoked("late", ISSUER) is False
    producer.append_revocation("grant", "late", signer=Signer())
    writer.refresh(*signed())
    assert reader.revoked("late", ISSUER) is True


@pytest.mark.parametrize("seconds", [-1, 61])
def test_reused_snapshot_still_obeys_clock_rollback_and_expiry(world: World, seconds: int) -> None:
    """Reuse never skips the per-lookup clock high-water mark or freshness window."""
    _, _, time, _, adapter, _ = world
    a = adapter()
    a.refresh(*world[5]())
    assert a.revoked("safe", ISSUER) is False
    time[0] += timedelta(seconds=seconds)
    unavailable(a)
    time[0] = NOW + timedelta(seconds=1)
    if seconds < 0:
        assert a.revoked("safe", ISSUER) is False
    else:
        unavailable(a)


def test_restart_reverifies_and_failed_refresh_drops_reuse(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reuse is per-instance memory: restart reverifies, and a failed refresh discards it."""
    producer, _, _, _, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is False
    restarted = adapter()
    restarted.refresh(*signed())
    replays = counted(restarted, monkeypatch)
    assert restarted.revoked("safe", ISSUER) is False
    assert replays == []
    with pytest.raises(Exception):
        restarted.refresh(b"{}", [])
    unavailable(restarted)
    assert restarted._snapshot_memo is None


def test_lookup_replays_a_changed_snapshot_outside_the_cache_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A full replay after another writer's refresh must not block other cache writers."""
    producer, _, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    writer.refresh(*signed())
    lock_free = lock_probe(reader, monkeypatch)
    assert reader.revoked("late", ISSUER) is True
    assert lock_free == [True]
    # The locked decision reused the outside-lock verification of the same bytes.
    assert reader.revoked("safe", ISSUER) is False
    assert lock_free == [True]


def lock_probe(lookup: Any, monkeypatch: pytest.MonkeyPatch) -> list[bool]:
    """Record, per full replay, whether another connection could take the cache write lock."""
    original = lookup._verify
    lock_free: list[bool] = []

    def probe(*args: Any) -> Any:
        """Try a zero-wait write lock from a second connection, then replay for real."""
        with closing(sqlite3.connect(lookup.cache_path, timeout=0, isolation_level=None)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("ROLLBACK")
                lock_free.append(True)
            except sqlite3.OperationalError:
                lock_free.append(False)
        return original(*args)

    monkeypatch.setattr(lookup, "_verify", probe)
    return lock_free


def test_refresh_replays_new_input_once_and_outside_the_cache_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refresh verifies its input before locking and reuses its own previous snapshot record."""
    producer, _, _, _, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    lock_free = lock_probe(a, monkeypatch)
    a.refresh(*signed())
    assert lock_free == [True]
    assert a.revoked("late", ISSUER) is True
    assert lock_free == [True]


def test_refresh_rechecks_trust_after_taking_the_cache_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Key retirement between outside-lock verification and the locked commit is refused."""
    from contextlib import contextmanager

    producer, store, _, keys, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    a = adapter()
    raw, events = signed()
    transaction = a._transaction
    entered: list[int] = []

    @contextmanager
    def retire_on_second_lock() -> Iterator[sqlite3.Connection]:
        """Retire the key just as the refresh's main write transaction begins."""
        entered.append(1)
        if len(entered) == 2:
            keys.pop((ISSUER, "key-1"))
        with transaction() as database:
            yield database

    monkeypatch.setattr(a, "_transaction", retire_on_second_lock)
    with pytest.raises(Exception):
        a.refresh(raw, events)
    assert len(entered) >= 2
    assert store.acked_through(ISSUER) == 0
    with sqlite3.connect(a.cache_path) as db:
        assert db.execute("SELECT COUNT(*) FROM verified_snapshot").fetchone()[0] == 0
    unavailable(a)


def test_concurrent_lookups_replay_a_changed_snapshot_once(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Threads that find the same changed snapshot share one full replay, not one each."""
    import time as wall

    producer, _, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    writer.refresh(*signed())
    original = reader._verify
    replays: list[int] = []

    def slow(*args: Any) -> Any:
        """Widen the replay window so concurrent lookups overlap it."""
        replays.append(1)
        wall.sleep(0.2)
        return original(*args)

    monkeypatch.setattr(reader, "_verify", slow)
    start = threading.Barrier(4)
    answers: list[bool | str] = []

    def lookup() -> None:
        """Start together, then record the decision or the unavailability."""
        start.wait()
        try:
            answers.append(reader.revoked("late", ISSUER))
        except MODULE.RevocationUnavailable:
            answers.append("unavailable")

    threads = [threading.Thread(target=lookup) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert replays == [1]
    assert answers == [True] * 4


@pytest.mark.parametrize("change", ["retired", "replaced"])
def test_key_retirement_or_replacement_during_lookup_verification_fails_closed(
    world: World, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    """O2: Trust retiring or replacing while _verify runs must fail closed and never return allow."""
    _, _, _, keys, adapter, signed = world
    a = adapter()
    a.refresh(*signed())
    assert a.revoked("safe", ISSUER) is False

    a._snapshot_memo = None
    original_verify = a._verify

    def verify_and_change_trust(raw: bytes, events: list[dict[str, Any]], now: datetime) -> Any:
        """Change issuer trust immediately after signature verification."""
        state = original_verify(raw, events, now)
        if change == "retired":
            keys.pop((ISSUER, "key-1"))
        else:
            keys[(ISSUER, "key-1")] = crypto_sign_seed_keypair(b"9" * 32)[0]
        return state

    monkeypatch.setattr(a, "_verify", verify_and_change_trust)
    unavailable(a)


@pytest.mark.parametrize("change", ["retired", "replaced"])
def test_key_retirement_or_replacement_during_refresh_verification_fails_closed(
    world: World, monkeypatch: pytest.MonkeyPatch, change: str,
) -> None:
    """O2: Trust retiring or replacing while refresh verifies must fail closed."""
    _, store, _, keys, adapter, signed = world
    a = adapter()
    raw, events = signed()
    original_verify = a._verify

    def verify_and_change_trust(raw_bytes: bytes, evts: list[dict[str, Any]], now: datetime) -> Any:
        """Change issuer trust immediately after signature verification."""
        state = original_verify(raw_bytes, evts, now)
        if change == "retired":
            keys.pop((ISSUER, "key-1"))
        else:
            keys[(ISSUER, "key-1")] = crypto_sign_seed_keypair(b"9" * 32)[0]
        return state

    monkeypatch.setattr(a, "_verify", verify_and_change_trust)
    with pytest.raises(MODULE.RevocationUnavailable):
        a.refresh(raw, events)
    unavailable(a)
    assert store.acked_through(ISSUER) == 0


def test_transient_trust_change_during_prewarm_refuses_lookup(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A detected trust change cannot be hidden by a later successful replay."""
    _, _, _, keys, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    lookup._snapshot_memo = None
    original = lookup._trust
    calls = 0

    def transient_trust(key_ids: Any) -> Any:
        """Remove trust for the post-verification sample, then restore it."""
        nonlocal calls
        calls += 1
        if calls == 2:
            return None
        return original(key_ids)

    monkeypatch.setattr(lookup, "_trust", transient_trust)
    unavailable(lookup)
    assert keys[(ISSUER, "key-1")] == PUBLIC


@pytest.mark.parametrize("operation", ["lookup", "refresh"])
def test_detected_transient_trust_change_refuses_without_retry(
    world: World, monkeypatch: pytest.MonkeyPatch, operation: str,
) -> None:
    """A changed locked trust sample refuses even when trust immediately recovers."""
    _, _, _, _, adapter, signed = world
    lookup = adapter()
    snapshot = signed()
    lookup.refresh(*snapshot)
    original = lookup._trust
    calls = 0
    changed_call = 1 if operation == "lookup" else 3

    def transient_trust(key_ids: Any) -> Any:
        """Return a changed key for the locked trust sample only."""
        nonlocal calls
        calls += 1
        if calls == changed_call:
            return (("key-1", b"x" * 32),)
        return original(key_ids)

    monkeypatch.setattr(lookup, "_trust", transient_trust)
    if operation == "lookup":
        unavailable(lookup)
    else:
        with pytest.raises(MODULE.RevocationUnavailable):
            lookup.refresh(*snapshot)


@pytest.mark.parametrize("operation", ["prewarm", "warm", "refresh"])
def test_once_raising_key_resolver_refuses_current_operation(
    world: World, monkeypatch: pytest.MonkeyPatch, operation: str,
) -> None:
    """A transient resolver outage cannot turn into an allow by retrying."""
    _, _, _, _, adapter, signed = world
    lookup = adapter()
    snapshot = signed()
    lookup.refresh(*snapshot)
    if operation == "prewarm":
        lookup._snapshot_memo = None
    original = lookup._keys._public_key_for
    calls = 0

    def raises_once(issuer: str, key: str) -> bytes | None:
        """Fail the first trusted read and recover on later reads."""
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("resolver unavailable")
        return original(issuer, key)

    monkeypatch.setattr(lookup._keys, "_public_key_for", raises_once)
    if operation == "refresh":
        with pytest.raises(MODULE.RevocationUnavailable):
            lookup.refresh(*snapshot)
    else:
        unavailable(lookup)


def test_event_crypto_is_outside_refresh_cache_write_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every event primitive must run before the nested write-lock interval."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    lookup = adapter()
    original = wire.verify_event
    free: list[bool] = []

    def probe(*args: Any) -> bool:
        """Probe actual event crypto instead of only the outer replay method."""
        with closing(sqlite3.connect(lookup.cache_path, timeout=0, isolation_level=None)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("ROLLBACK")
                free.append(True)
            except sqlite3.OperationalError:
                free.append(False)
        return original(*args)

    monkeypatch.setattr(wire, "verify_event", probe)
    lookup.refresh(*signed())
    assert free and all(free)


def test_separate_writer_old_snapshot_replay_is_outside_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A newly opened refresher must not replay its old snapshot under lock."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    adapter().refresh(*signed())
    other = adapter()
    free = lock_probe(other, monkeypatch)
    other.refresh(*signed())
    assert free and all(free)


def test_prepared_event_verifier_misses_fail_closed(world: World) -> None:
    """Changing any cryptographic tuple component must not hit prepared evidence."""
    producer, _, _, keys, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    lookup = adapter()
    _, events = signed()
    prepared = lookup._prepare_ingest_verifier(events, (("key-1", PUBLIC),))
    event = events[0]
    assert prepared.verify_event("key-1", event["event_digest"], event["signature"])
    assert not prepared.verify_event("other", event["event_digest"], event["signature"])
    assert not prepared.verify_event("key-1", "0" * 64, event["signature"])
    assert not prepared.verify_event("key-1", event["event_digest"], "0" * len(event["signature"]))
    keys[(ISSUER, "key-1")] = b"x" * 32
    with pytest.raises(MODULE.RevocationUnavailable):
        prepared.verify_event("key-1", event["event_digest"], event["signature"])


def test_preparation_does_not_hold_cache_writer_and_lookup_progresses(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A separate serving adapter can make progress while refresh prepares crypto."""
    _, _, _, _, adapter, signed = world
    serving, writer = adapter(), adapter()
    snapshot = signed()
    serving.refresh(*snapshot)
    entered, release = threading.Event(), threading.Event()
    errors: list[BaseException] = []
    original = writer._prepare_ingest_verifier

    def blocked(*args: Any) -> Any:
        """Pause only outside-lock preparation using bounded synchronization."""
        entered.set()
        assert release.wait(5)
        return original(*args)

    def refresh() -> None:
        """Keep thread failures visible to the test owner."""
        try:
            writer.refresh(*snapshot)
        except BaseException as error:
            errors.append(error)

    monkeypatch.setattr(writer, "_prepare_ingest_verifier", blocked)
    worker = threading.Thread(target=refresh)
    worker.start()
    try:
        assert entered.wait(5)
        assert serving.revoked("safe", ISSUER) is False
    finally:
        release.set()
        worker.join(5)
    assert not worker.is_alive() and not errors


def test_changed_old_snapshot_never_replays_under_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A cross-process replacement after preparation refuses this refresh."""
    _, store, _, _, adapter, signed = world
    lookup = adapter()
    snapshot = signed()
    lookup.refresh(*snapshot)
    original = lookup._prepare_previous_snapshot

    def replace_after_prepare() -> Any:
        """Change exact durable bytes after their historical authentication."""
        memo = original()
        with sqlite3.connect(lookup.cache_path) as db:
            db.execute("UPDATE verified_snapshot SET feed=?", (b"[ ]",))
        return memo

    monkeypatch.setattr(lookup, "_prepare_previous_snapshot", replace_after_prepare)
    free = lock_probe(lookup, monkeypatch)
    with pytest.raises(MODULE.RevocationUnavailable):
        lookup.refresh(*snapshot)
    assert all(free)
    assert store.acked_through(ISSUER) == 0
    unavailable(lookup)


def test_trust_loss_after_ack_blocks_freshness_publication(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Committed denials may survive trust loss, but new freshness must not."""
    producer, store, _, keys, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    lookup = adapter()
    original = store.ingest_events

    def revoke_after_ack(*args: Any) -> None:
        """Remove trust in the exact post-ack/pre-publication window."""
        original(*args)
        keys.clear()

    monkeypatch.setattr(store, "ingest_events", revoke_after_ack)
    with pytest.raises(MODULE.RevocationUnavailable):
        lookup.refresh(*signed())
    assert store.acked_through(ISSUER) == 1
    with sqlite3.connect(lookup.cache_path) as db:
        assert db.execute("SELECT COUNT(*) FROM verified_snapshot").fetchone()[0] == 0


def test_public_duplicate_ingest_still_checks_signature(world: World) -> None:
    """Optimized adapter evidence does not relax the public ingestion port."""
    from orama.graph.dispatch_attempts import EventRefused

    producer, store, _, _, adapter, signed = world
    producer.append_revocation("grant", "bad", signer=Signer())
    lookup = adapter()
    snapshot = signed()
    lookup.refresh(*snapshot)
    damaged = deepcopy(snapshot[1])
    damaged[0]["signature"] = wire.sign_event(b"x" * 32, damaged[0]["event_digest"])
    with pytest.raises(EventRefused) as caught:
        store.ingest_events(ISSUER, damaged, lookup._keys)
    assert caught.value.reason == "event_signature"


def test_lookup_uses_one_durable_clock_transaction(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A lookup need not acquire the same SQLite writer twice."""
    from contextlib import contextmanager

    _, _, _, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    original = lookup._transaction
    writes: list[int] = []

    @contextmanager
    def count() -> Iterator[sqlite3.Connection]:
        """Count committed-clock transaction entries."""
        writes.append(1)
        with original() as db:
            yield db

    monkeypatch.setattr(lookup, "_transaction", count)
    assert lookup.revoked("safe", ISSUER) is False
    assert writes == [1]


def test_refused_lookup_preserves_forward_clock(world: World) -> None:
    """Consolidating transactions must still commit time on stale-snapshot refusal."""
    _, _, now, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    now[0] += timedelta(seconds=61)
    unavailable(lookup)
    with sqlite3.connect(lookup.cache_path) as db:
        at = db.execute("SELECT at FROM observed_clock WHERE singleton=1").fetchone()[0]
    assert wire.parse_timestamp(at) == now[0]
    now[0] -= timedelta(seconds=1)
    with pytest.raises(ValueError, match="clock rollback"):
        lookup._observe_time()


def test_trust_change_in_approval_callback_refuses_lookup(world: World) -> None:
    """A trusted callback cannot leave a decision using newly retired keys."""
    _, _, _, keys, adapter, signed = world

    def retire(grant: str, issuer: str) -> str:
        """Simulate trust changing after cache verification but before decision."""
        keys.clear()
        return ""

    lookup = adapter(approval_ref_for=retire)
    lookup.refresh(*signed())
    unavailable(lookup)


def test_prepared_verifier_resolves_only_each_events_key(world: World) -> None:
    """Multiple signing keys must not turn N event checks into N-squared reads."""
    trust = tuple((f"key-{n}", PUBLIC) for n in range(16))
    calls: list[str] = []

    def sample(ids: list[str]) -> tuple[tuple[str, bytes], ...]:
        """Count trusted resolver reads independently of cryptography."""
        calls.extend(ids)
        return tuple((key, PUBLIC) for key in ids)

    entries = frozenset((ISSUER, key, PUBLIC, "digest", "signature") for key, _ in trust)
    prepared = MODULE._PreparedEventVerifier(ISSUER, entries, trust, sample)
    for key, _ in trust:
        assert prepared.verify_event(key, "digest", "signature")
    assert len(calls) == 16


def test_prewarm_trust_refusal_still_commits_forward_clock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An already detected prewarm error is retained while time commits, not retried."""
    _, _, now, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    now[0] += timedelta(seconds=1)
    raw, _ = signed()
    with sqlite3.connect(lookup.cache_path) as db:
        db.execute("UPDATE verified_snapshot SET raw_state=?", (raw,))
    original = lookup._keys._public_key_for
    calls: list[int] = []

    def once(issuer: str, key: str) -> bytes | None:
        """Fail one trusted read, making automatic recovery observable."""
        calls.append(1)
        if len(calls) == 1:
            raise OSError("synthetic-trust-outage")
        return original(issuer, key)

    monkeypatch.setattr(lookup._keys, "_public_key_for", once)
    unavailable(lookup)
    with sqlite3.connect(lookup.cache_path) as db:
        at = db.execute("SELECT at FROM observed_clock").fetchone()[0]
    assert wire.parse_timestamp(at) == now[0]
    assert calls == [1]


def lookups_together(readers: list[Any]) -> tuple[list[bool | str], list[float]]:
    """Run one lookup per reader from a common start; return answers and elapsed seconds."""
    import time as wall

    start = threading.Barrier(len(readers))
    answers: list[bool | str] = []
    elapsed: list[float] = []

    def lookup(reader: Any) -> None:
        """Record this caller's whole wait, whatever the outcome."""
        start.wait(30)
        began = wall.monotonic()
        try:
            answers.append(reader.revoked("safe", ISSUER))
        except MODULE.RevocationUnavailable:
            answers.append("unavailable")
        elapsed.append(wall.monotonic() - began)

    threads = [threading.Thread(target=lookup, args=(reader,), daemon=True) for reader in readers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert len(elapsed) == len(readers), "a lookup never returned"
    return answers, elapsed


def test_same_cache_adapters_never_contend_inside_one_process(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prewarm reads and write transactions of one cache file take turns, across instances."""
    import time as wall

    _, _, _, _, adapter, signed = world
    first, second = adapter(), adapter()
    snapshot = signed()
    first.refresh(*snapshot)
    second.refresh(*snapshot)
    guard = threading.Lock()
    opened, most = [0], [0]

    class Counted(sqlite3.Connection):
        """Count connections of this cache that are open at the same moment."""

        def close(self) -> None:
            """Leave the open population exactly once per connection."""
            super().close()
            with guard:
                opened[0] -= 1

    original = sqlite3.connect

    def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        """Widen each open window so unqueued callers must overlap."""
        with guard:
            opened[0] += 1
            most[0] = max(most[0], opened[0])
        wall.sleep(0.002)
        return original(*args, factory=Counted, **kwargs)

    monkeypatch.setattr(MODULE.sqlite3, "connect", connect)
    # Overlap is the subject here, not the limit; slow disks must not turn it into a timeout.
    monkeypatch.setattr(MODULE, "CACHE_LOCK_WAIT_SECONDS", 30)
    answers, _ = lookups_together([first, second] * 4)
    assert answers == [False] * 8
    assert most == [1]
    assert opened == [0]


def test_every_name_of_one_cache_file_shares_its_queue(world: World, tmp_path: Path) -> None:
    """Path spellings and hard links share a queue; a different cache never waits on it."""
    import os

    def named(path: Any) -> Any:
        """Open an adapter on the same store through another cache path."""
        return MODULE.RevocationFeedAdapter(
            path, store=world[1], issuer_id=ISSUER, clock=lambda: NOW,
            public_key_for=lambda *_: PUBLIC)

    first = world[4]()
    (tmp_path / "sub").mkdir()
    os.link(tmp_path / "cache.db", tmp_path / "linked.db")
    names = [tmp_path / "sub" / ".." / "cache.db", tmp_path / "linked.db"]
    if sys.platform == "win32":
        names += ["\\\\?\\" + str(tmp_path / "cache.db"), str(tmp_path / "CACHE.DB")]
    for name in names:
        assert named(name)._gate is first._gate, name
    assert named(tmp_path / "other.db")._gate is not first._gate


def test_queue_falls_back_to_the_path_without_a_file_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, world: World,
) -> None:
    """A filesystem that reports no identity still gives one path one queue."""
    first = world[4]()
    monkeypatch.setattr(MODULE.os, "stat", lambda *_a, **_k: (_ for _ in ()).throw(OSError()))
    gate = MODULE._gate_for(first.cache_path)
    assert MODULE._gate_for(tmp_path / "." / "cache.db") is gate
    assert MODULE._gate_for(tmp_path / "other.db") is not gate


@pytest.mark.parametrize("callers", [1, 8])
@pytest.mark.parametrize("holder", ["lookup", "refresh"])
def test_whole_lookup_waits_at_most_one_limit(
    world: World, monkeypatch: pytest.MonkeyPatch, holder: str, callers: int,
) -> None:
    """Prewarm and decision share one limit, and simultaneous callers do not add theirs up."""
    _, store, _, _, adapter, signed = world
    entered, release = threading.Event(), threading.Event()

    def pause(*_: Any) -> str:
        """Hold the cache write transaction until every measured lookup is done."""
        entered.set()
        assert release.wait(60)
        return ""

    slow, reader = adapter(approval_ref_for=pause), adapter()
    snapshot = signed()
    slow.refresh(*snapshot)
    reader.refresh(*snapshot)
    if holder == "lookup":
        def work() -> Any:
            """Look up through the adapter whose approval callback pauses."""
            return slow.revoked("safe", ISSUER)
    else:
        original = store.ingest_events
        monkeypatch.setattr(store, "ingest_events", lambda *a: (pause(), original(*a)))

        def work() -> Any:
            """Refresh while event ingestion pauses."""
            return slow.refresh(*snapshot)
    # A long limit keeps scheduling noise small next to one extra wait.
    monkeypatch.setattr(MODULE, "CACHE_LOCK_WAIT_SECONDS", 1.0)
    errors: list[BaseException] = []
    limits: dict[int, list[float]] = {}
    turn = reader._gate.turn
    together = threading.Barrier(callers)

    def recorded(limit: float, **kwargs: Any) -> Any:
        """Note each caller's remaining wait; hold its first turn until every caller is here."""
        waits = limits.setdefault(threading.get_ident(), [])
        waits.append(limit)
        if len(waits) == 1:
            together.wait(30)
        return turn(limit, **kwargs)

    def hold() -> None:
        """Keep holder failures visible to the test owner."""
        try:
            work()
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    try:
        assert entered.wait(30)
        monkeypatch.setattr(reader._gate, "turn", recorded)
        answers, _ = lookups_together([reader] * callers)
        monkeypatch.setattr(reader._gate, "turn", turn)
    finally:
        release.set()
        thread.join(60)
    assert not thread.is_alive() and not errors
    assert answers == ["unavailable"] * callers
    assert len(limits) == callers
    for first, second in limits.values():
        # A lookup holder blocks the read, which then leaves nothing for the transaction.
        assert first == 1.0 and second <= (0.0 if holder == "lookup" else first)
    # Callers that waited one after another could never all have reached the queue at once.
    assert not together.broken
    assert reader.revoked("safe", ISSUER) is False


def test_queue_and_sqlite_waits_share_one_limit(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What a real queue wait uses up is no longer available to a real foreign lock."""
    _, _, _, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    clock = [1000.0]
    monkeypatch.setattr(MODULE, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    # Long for the queue, so a slow machine cannot time out there; half a second stays.
    monkeypatch.setattr(MODULE, "CACHE_LOCK_WAIT_SECONDS", 32.0)
    held, queued = threading.Event(), threading.Event()
    wait_for, connect = lookup._gate._changed.wait_for, lookup._connect
    opened: list[float] = []

    def waiting(*args: Any) -> Any:
        """Report the waiter while it still owns the condition, so no release can slip by."""
        queued.set()
        return wait_for(*args)

    def recorded(timeout: float | None = None) -> sqlite3.Connection:
        """Note the wait SQLite is given."""
        opened.append(timeout)
        return connect(timeout)

    def hold() -> None:
        """Release only after the waiter queued and 31.5 seconds passed on its clock."""
        with lookup._gate.turn(30):
            held.set()
            assert queued.wait(30)
            clock[0] += 31.5

    # This connection never joins the queue, exactly like another process.
    with closing(sqlite3.connect(lookup.cache_path, isolation_level=None)) as foreign:
        foreign.execute("BEGIN IMMEDIATE")
        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        assert held.wait(30)
        monkeypatch.setattr(lookup._gate._changed, "wait_for", waiting)
        monkeypatch.setattr(lookup, "_connect", recorded)
        with pytest.raises(sqlite3.OperationalError) as caught:
            with lookup._transaction():
                pytest.fail("entered while another connection held the lock")
        assert opened == [0.5]
        assert caught.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
        holder.join(30)
        foreign.execute("ROLLBACK")
    monkeypatch.setattr(lookup, "_connect", connect)
    assert lookup.revoked("safe", ISSUER) is False


def test_queue_timeout_is_the_sqlite_busy_error(world: World) -> None:
    """Callers that inspect the error see the same class, text and code as SQLite's own."""
    lookup = world[4]()
    with lookup._gate.turn(1):
        with pytest.raises(sqlite3.OperationalError, match="database is locked") as queued:
            with lookup._gate.turn(0):
                pytest.fail("two holders at once")
    assert queued.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
    assert queued.value.sqlite_errorname == "SQLITE_BUSY"


def test_prewarm_read_passes_a_refresh_holding_the_cache(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A long refresh must not make every lookup's prewarm read wait out the limit."""
    producer, store, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    entered, release = threading.Event(), threading.Event()
    original, errors = store.ingest_events, []

    def paused(*args: Any) -> None:
        """Hold the refresh inside its cache write transaction."""
        entered.set()
        assert release.wait(60)
        original(*args)

    def refresh() -> None:
        """Keep thread failures visible to the test owner."""
        try:
            writer.refresh(*snapshot)
        except BaseException as error:
            errors.append(error)

    snapshot = signed()
    monkeypatch.setattr(store, "ingest_events", paused)
    # A turn longer than the join below proves the read did not queue.
    monkeypatch.setattr(MODULE, "CACHE_LOCK_WAIT_SECONDS", 50)
    worker = threading.Thread(target=refresh, daemon=True)
    worker.start()
    try:
        assert entered.wait(30)
        done: list[Any] = []
        read = threading.Thread(target=lambda: done.append(reader._read_snapshot()), daemon=True)
        read.start()
        read.join(30)
        assert done and done[0] is not None
    finally:
        release.set()
        worker.join(60)
    assert not worker.is_alive() and not errors
    assert reader.revoked("late", ISSUER) is True


@pytest.mark.parametrize("error", [RuntimeError, KeyboardInterrupt, SystemExit])
def test_failed_transaction_gives_up_its_turn(world: World, error: type[BaseException]) -> None:
    """No kind of exception inside a transaction can leave the cache queue occupied."""
    lookup = world[4]()
    with pytest.raises(error):
        with lookup._transaction():
            raise error("interrupted")
    with lookup._gate.turn(0) as left:
        assert left == 0


def test_interrupted_wait_neither_takes_nor_frees_the_turn(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An interrupt while queueing leaves the holder's turn alone."""
    gate = world[4]()._gate
    with gate.turn(1):
        with monkeypatch.context() as patch:
            def interrupted(*_: Any) -> bool:
                """Model Ctrl+C arriving while the caller waits."""
                raise KeyboardInterrupt

            patch.setattr(gate._changed, "wait_for", interrupted)
            with pytest.raises(KeyboardInterrupt):
                with gate.turn(1):
                    pytest.fail("entered after an interrupt")
        with pytest.raises(sqlite3.OperationalError):
            with gate.turn(0):
                pytest.fail("the interrupted caller freed someone else's turn")
    with gate.turn(0):
        pass


def test_reentrant_callback_is_refused_and_leaves_the_queue_free(world: World) -> None:
    """A callback that breaks the contract by calling back in fails closed, without a hang."""
    _, _, _, _, adapter, signed = world
    inner: list[str] = []

    def reenter(*_: Any) -> str:
        """Try a nested lookup while the outer one holds the turn."""
        try:
            lookup.revoked("safe", ISSUER)
        except MODULE.RevocationUnavailable:
            inner.append("unavailable")
        return ""

    lookup = adapter(approval_ref_for=reenter)
    lookup.refresh(*signed())
    lookup.revoked("safe", ISSUER)
    assert inner == ["unavailable"]
    with lookup._gate.turn(0):
        pass


def test_fork_reset_frees_inherited_turns_of_live_adapters(world: World) -> None:
    """The child-side reset revives existing adapters and ignores a stale holder's release."""
    _, _, _, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    gate = lookup._gate
    stale = gate.turn(1)
    stale.__enter__()
    MODULE._GATES_LOCK.acquire()
    gate._changed.acquire()
    MODULE._reset_gates_in_child()
    assert lookup.revoked("safe", ISSUER) is False
    assert adapter()._gate is gate
    with gate.turn(1):
        stale.__exit__(None, None, None)
        with pytest.raises(sqlite3.OperationalError):
            with gate.turn(0):
                pytest.fail("a turn from before the fork freed the current one")


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="needs os.fork")
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_forked_child_does_not_inherit_a_busy_queue(world: World) -> None:
    """Fork while another thread owns the turn and both locks; the child still gets answers."""
    import os
    import signal

    _, _, _, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    ready, release = threading.Event(), threading.Event()

    def hold() -> None:
        """Own everything a fork could freeze."""
        with lookup._gate.turn(1), MODULE._GATES_LOCK, lookup._gate._changed:
            ready.set()
            release.wait(60)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert ready.wait(30)
    child = os.fork()
    if child == 0:
        code = 1
        try:
            signal.alarm(20)
            existing = lookup.revoked("safe", ISSUER) is False
            with adapter()._transaction():
                code = 0 if existing else 2
        finally:
            os._exit(code)
    try:
        _, status = os.waitpid(child, 0)
    finally:
        release.set()
        holder.join(60)
    assert os.waitstatus_to_exitcode(status) == 0
    assert lookup.revoked("safe", ISSUER) is False


def refresh_between_prewarm_and_decision(
    reader: Any, monkeypatch: pytest.MonkeyPatch, refreshes: list[Callable[[], Any]],
) -> None:
    """Run one queued refresh after each prewarm, just before the lookup takes the lock."""
    original = reader._prewarm

    def prewarm(now: datetime) -> None:
        """Finish the real prewarm, even a failing one, then let another writer publish."""
        try:
            original(now)
        finally:
            if refreshes:
                refreshes.pop(0)()

    monkeypatch.setattr(reader, "_prewarm", prewarm)


def test_refresh_during_a_lookup_never_forces_a_replay_under_the_lock(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A snapshot published after the prewarm is replayed unlocked, in the same lookup."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "early", signer=Signer())
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    newer = signed()
    refresh_between_prewarm_and_decision(reader, monkeypatch, [lambda: writer.refresh(*newer)])
    lock_free = lock_probe(reader, monkeypatch)
    checked = dict(reader._event_crypto)
    assert checked
    assert reader.revoked("late", ISSUER) is True
    assert lock_free == [True]
    # A newer snapshot is not a trust failure, so earlier signature checks stay usable.
    assert dict(reader._event_crypto) == checked


def test_snapshots_that_keep_changing_refuse_the_lookup(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second change during one lookup is a retryable refusal, not an endless loop."""
    producer, _, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    refreshes: list[Callable[[], Any]] = []
    for name in ("one", "two"):
        producer.append_revocation("grant", name, signer=Signer())
        refreshes.append(lambda snapshot=signed(): writer.refresh(*snapshot))
    refresh_between_prewarm_and_decision(reader, monkeypatch, refreshes)
    lock_free = lock_probe(reader, monkeypatch)
    unavailable(reader)
    assert refreshes == [] and all(lock_free)
    assert reader.revoked("two", ISSUER) is True


def expired_unmemoized(world: World) -> tuple[Any, Any]:
    """Return a ready reader, and a writer, whose cached snapshot expired before the reader saw it."""
    producer, _, time, _, adapter, signed = world
    producer.append_revocation("grant", "early", signer=Signer())
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    time[0] += timedelta(seconds=1)
    writer.refresh(*signed())
    time[0] += timedelta(seconds=61)
    return reader, writer


def prewarms(reader: Any, monkeypatch: pytest.MonkeyPatch) -> list[datetime]:
    """Record one entry per lookup pass."""
    original = reader._prewarm
    passes: list[datetime] = []

    def prewarm(now: datetime) -> None:
        """Count the pass before running the real preparation."""
        passes.append(now)
        original(now)

    monkeypatch.setattr(reader, "_prewarm", prewarm)
    return passes


def overwrite(reader: Any, raw: bytes | str, events: list[dict[str, Any]]) -> None:
    """Replace the cached row directly, as no honest refresh would."""
    feed = b"[" + b",".join(wire.canonical_bytes(event) for event in events) + b"]"
    with closing(sqlite3.connect(reader.cache_path, isolation_level=None)) as db:
        db.execute("UPDATE verified_snapshot SET raw_state=?, feed=?", (raw, feed))


@pytest.mark.parametrize(("grant", "revoked"), [("late", True), ("safe", False)])
def test_replaced_expired_snapshot_is_decided_in_the_same_lookup(
    world: World, monkeypatch: pytest.MonkeyPatch, grant: str, revoked: bool,
) -> None:
    """A fresh snapshot published after an expired one failed preparation is verified unlocked."""
    producer, _, _, _, _, signed = world
    reader, writer = expired_unmemoized(world)
    producer.append_revocation("grant", "late", signer=Signer())
    newer = signed()
    passes = prewarms(reader, monkeypatch)
    refresh_between_prewarm_and_decision(reader, monkeypatch, [lambda: writer.refresh(*newer)])
    lock_free = lock_probe(reader, monkeypatch)
    checked = dict(reader._event_crypto)
    assert checked
    assert reader.revoked(grant, ISSUER) is revoked
    assert len(passes) == 2 and lock_free == [True, True]
    # Neither an expired snapshot nor a newer one is a trust failure.
    assert dict(reader._event_crypto) == checked


def test_unchanged_expired_snapshot_is_refused_in_one_pass(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture,
) -> None:
    """Without a replacement the preparation error stands and nothing is retried."""
    reader, _ = expired_unmemoized(world)
    passes = prewarms(reader, monkeypatch)
    lock_free = lock_probe(reader, monkeypatch)
    with caplog.at_level(logging.WARNING), pytest.raises(MODULE.RevocationUnavailable) as caught:
        reader.revoked("safe", ISSUER)
    assert type(caught.value) is MODULE.RevocationUnavailable
    assert str(caught.value) == "revocation feed lookup failed"
    assert caplog.messages == ["revocation lookup failed closed: PublicationRefused"]
    assert len(passes) == 1 and lock_free == [True]


def test_unchanged_snapshot_raises_the_preparation_error_itself(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A trust refusal for unchanged bytes reaches the caller as the same object."""
    reader, _ = expired_unmemoized(world)
    refusal = MODULE.RevocationUnavailable("synthetic trust refusal")

    def refuse(*args: Any) -> None:
        """Fail preparation with one identifiable error."""
        raise refusal

    monkeypatch.setattr(reader, "_verify", refuse)
    passes = prewarms(reader, monkeypatch)
    with pytest.raises(MODULE.RevocationUnavailable) as caught:
        reader.revoked("safe", ISSUER)
    assert caught.value is refusal and len(passes) == 1


@pytest.mark.parametrize("replacement", ["expired", "invalid"])
def test_unverifiable_replacement_of_a_failed_snapshot_is_refused(
    world: World, monkeypatch: pytest.MonkeyPatch, replacement: str,
) -> None:
    """The second pass verifies the replacement fully and refuses a bad one."""
    producer, _, time, _, _, signed = world
    reader, _ = expired_unmemoized(world)
    producer.append_revocation("grant", "late", signer=Signer())
    if replacement == "expired":
        raw, events = signed(at=time[0] - timedelta(seconds=61))
    else:
        raw, events = signed()
        raw = resign(raw, head_event_digest="sha256:" + "0" * 64)
    passes = prewarms(reader, monkeypatch)
    refresh_between_prewarm_and_decision(reader, monkeypatch, [lambda: overwrite(reader, raw, events)])
    lock_free = lock_probe(reader, monkeypatch)
    with pytest.raises(MODULE.RevocationUnavailable) as caught:
        reader.revoked("safe", ISSUER)
    assert type(caught.value) is MODULE.RevocationUnavailable
    assert len(passes) == 2 and lock_free == [True, True]


@pytest.mark.parametrize("first", ["fresh", "expired"])
def test_snapshot_replaced_again_during_the_retry_is_refused(
    world: World, monkeypatch: pytest.MonkeyPatch, first: str,
) -> None:
    """A second change ends the lookup with a retryable refusal after two passes."""
    producer, _, time, _, _, signed = world
    reader, writer = expired_unmemoized(world)
    producer.append_revocation("grant", "one", signer=Signer())
    one = signed(at=time[0] if first == "fresh" else time[0] - timedelta(seconds=61))
    producer.append_revocation("grant", "two", signer=Signer())
    two = signed()
    passes = prewarms(reader, monkeypatch)
    refreshes = [lambda: overwrite(reader, *one), lambda: writer.refresh(*two)]
    refresh_between_prewarm_and_decision(reader, monkeypatch, refreshes)
    lock_free = lock_probe(reader, monkeypatch)
    with pytest.raises(MODULE._SnapshotChanged):
        reader.revoked("two", ISSUER)
    assert len(passes) == 2 and refreshes == [] and lock_free == [True, True]
    assert reader.revoked("two", ISSUER) is True


@pytest.mark.parametrize(("fault", "at"), [
    ("outage", 1), ("outage", 2), ("retired", 1), ("retired", 2), ("replaced", 1), ("replaced", 2),
])
def test_trust_failure_is_final_even_when_the_snapshot_was_replaced(
    world: World, monkeypatch: pytest.MonkeyPatch, fault: str, at: int,
) -> None:
    """One bad trusted answer, before or during replay, refuses without a second pass."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "early", signer=Signer())
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    reader._snapshot_memo = None
    producer.append_revocation("grant", "late", signer=Signer())
    newer = signed()
    original = reader._keys._public_key_for
    calls: list[int] = []

    def once(issuer: str, key: str) -> bytes | None:
        """Give one bad answer at the chosen read, then recover."""
        calls.append(1)
        if len(calls) != at:
            return original(issuer, key)
        if fault == "outage":
            raise ValueError("synthetic-trust-outage")
        return None if fault == "retired" else crypto_sign_seed_keypair(b"2" * 32)[0]

    monkeypatch.setattr(reader._keys, "_public_key_for", once)
    passes = prewarms(reader, monkeypatch)
    refresh_between_prewarm_and_decision(reader, monkeypatch, [lambda: writer.refresh(*newer)])
    assert reader._event_crypto
    unavailable(reader)
    assert len(passes) == 1 and not reader._event_crypto
    assert reader.revoked("late", ISSUER) is True


class EventKeySigner(Signer):
    """Sign events under a second key identifier, so their trust can differ from the state's."""

    def active_key_id(self) -> str:
        """Return the event key identifier."""
        return "key-2"


@pytest.mark.parametrize("damage", ["signature", "head", "noncanonical"])
def test_invalid_snapshot_is_refused_even_when_replaced(
    world: World, monkeypatch: pytest.MonkeyPatch, damage: str,
) -> None:
    """Only staleness is retried: any other bad snapshot refuses in one pass."""
    producer, _, _, _, adapter, signed = world
    reader = adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "one", signer=Signer())
    raw, events = signed()
    if damage == "signature":
        document = json.loads(raw)
        document["signature"] = sign_state_body(b"2" * 32, document["body"])
        raw = wire.canonical_bytes(document)
    elif damage == "head":
        raw = resign(raw, head_event_digest="sha256:" + "0" * 64)
    overwrite(reader, raw, events)
    if damage == "noncanonical":
        with closing(sqlite3.connect(reader.cache_path, isolation_level=None)) as db:
            feed = db.execute("SELECT feed FROM verified_snapshot").fetchone()[0]
            db.execute("UPDATE verified_snapshot SET feed=?", (feed + b" ",))
    producer.append_revocation("grant", "two", signer=Signer())
    newer = signed()
    passes = prewarms(reader, monkeypatch)
    # A direct write: a refresh would itself refuse to read the damaged row.
    refresh_between_prewarm_and_decision(reader, monkeypatch, [lambda: overwrite(reader, *newer)])
    unavailable(reader)
    assert len(passes) == 1
    assert reader.revoked("two", ISSUER) is True


def test_key_replaced_before_preparation_is_refused_even_when_trust_returns(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A consistently wrong key looks like a bad signature and must not be retried."""
    producer, _, _, _, adapter, signed = world
    producer.append_revocation("grant", "early", signer=Signer())
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    assert reader.revoked("safe", ISSUER) is False
    producer.append_revocation("grant", "one", signer=Signer())
    writer.refresh(*signed())
    producer.append_revocation("grant", "two", signer=Signer())
    newer = signed()
    original = reader._keys._public_key_for
    other = crypto_sign_seed_keypair(b"2" * 32)[0]
    monkeypatch.setattr(reader._keys, "_public_key_for", lambda issuer, key: other)

    def restore() -> None:
        """Publish again and bring the right key back before the lookup locks."""
        writer.refresh(*newer)
        monkeypatch.setattr(reader._keys, "_public_key_for", original)

    passes = prewarms(reader, monkeypatch)
    refresh_between_prewarm_and_decision(reader, monkeypatch, [restore])
    unavailable(reader)
    assert len(passes) == 1
    assert reader.revoked("two", ISSUER) is True


@pytest.mark.parametrize(("fault", "at"), [
    ("retired", "event_key"), ("retired", "after"), ("replaced", "after"), ("outage", "after"),
])
def test_stale_snapshot_with_doubtful_trust_is_not_retried(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, fault: str, at: str,
) -> None:
    """A missing event key, or trust that differs after the stale refusal, is final."""
    producer, _, time, keys, adapter, signed = world
    keys[(ISSUER, "key-2")] = PUBLIC
    producer.append_revocation("grant", "early", signer=EventKeySigner())
    reader, writer = expired_unmemoized(world)
    newer = signed()
    original = reader._keys._public_key_for
    state_reads: list[str] = []

    def doubtful(issuer: str, key: str) -> bytes | None:
        """Answer one key badly: the event key, or the state key's third read (the resample)."""
        if key == "key-1":
            state_reads.append(key)
        if not (key == "key-2" if at == "event_key" else key == "key-1" and len(state_reads) == 3):
            return original(issuer, key)
        if fault == "outage":
            raise OSError("synthetic-trust-outage")
        return None if fault == "retired" else crypto_sign_seed_keypair(b"2" * 32)[0]

    monkeypatch.setattr(reader._keys, "_public_key_for", doubtful)

    def restore() -> None:
        """Publish a fresh snapshot and restore trust before the lookup locks."""
        writer.refresh(*newer)
        monkeypatch.setattr(reader._keys, "_public_key_for", original)

    passes = prewarms(reader, monkeypatch)
    refresh_between_prewarm_and_decision(reader, monkeypatch, [restore])
    with caplog.at_level(logging.WARNING):
        unavailable(reader)
    assert len(passes) == 1
    # The caller still sees the stale refusal, even when the resample itself failed.
    assert caplog.messages == ["revocation lookup failed closed: PublicationRefused"]
    assert reader.revoked("safe", ISSUER) is False


def test_one_threads_failed_preparation_does_not_leak_into_another(
    world: World, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While one lookup holds a failure, another on the same adapter decides in one pass."""
    reader, writer = expired_unmemoized(world)
    newer = world[5]()
    original = reader._prewarm
    failed, release = threading.Event(), threading.Event()
    passes: list[str] = []
    answers: dict[str, bool] = {}

    def prewarm(now: datetime) -> None:
        """Pause the first lookup after its preparation failed and before it locks."""
        passes.append(threading.current_thread().name)
        try:
            original(now)
        except Exception:
            failed.set()
            assert release.wait(30)
            raise

    def lookup() -> None:
        """Record a decision under this thread's name; a refusal records nothing."""
        answers[threading.current_thread().name] = reader.revoked("early", ISSUER)

    monkeypatch.setattr(reader, "_prewarm", prewarm)
    first = threading.Thread(target=lookup, name="first", daemon=True)
    second = threading.Thread(target=lookup, name="second", daemon=True)
    first.start()
    try:
        assert failed.wait(30)
        writer.refresh(*newer)
        second.start()
        second.join(30)
        assert answers == {"second": True} and passes == ["first", "second"]
    finally:
        release.set()
        first.join(30)
    assert answers == {"first": True, "second": True}
    assert passes == ["first", "second", "first"]


@pytest.mark.parametrize("row", ["missing", "text", "unread"])
def test_no_retry_without_replacement_bytes_tied_to_the_failure(
    world: World, monkeypatch: pytest.MonkeyPatch, row: str,
) -> None:
    """A removed or non-byte row, or a failure before any bytes were read, keeps the refusal."""
    reader, writer = expired_unmemoized(world)
    newer = world[5]()
    passes = prewarms(reader, monkeypatch)

    def change() -> None:
        """Alter the cached row after preparation failed."""
        if row == "missing":
            with closing(sqlite3.connect(reader.cache_path, isolation_level=None)) as db:
                db.execute("DELETE FROM verified_snapshot")
        elif row == "text":
            overwrite(reader, "not bytes", [])
        else:
            writer.refresh(*newer)

    refresh_between_prewarm_and_decision(reader, monkeypatch, [change])
    if row == "unread":
        def broken() -> None:
            """Fail before any snapshot bytes exist to bind the error to."""
            raise ValueError("synthetic-read-failure")

        monkeypatch.setattr(reader, "_read_snapshot", broken)
    with pytest.raises(MODULE.RevocationUnavailable) as caught:
        reader.revoked("safe", ISSUER)
    assert type(caught.value) is MODULE.RevocationUnavailable
    assert len(passes) == 1


def recorded_waits(
    lookup: Any, monkeypatch: pytest.MonkeyPatch, cost: float, setup: float = 0.0,
) -> tuple[list[tuple[str, float]], list[bool]]:
    """Run the cache on a controlled clock and record the wait each step is allowed.

    While the returned switch is on, every snapshot read, BEGIN and COMMIT costs ``cost``
    seconds and every connection's setup costs ``setup``. An "open" entry is a connection's
    lock wait; "read", "begin" and "commit" are the one set immediately before that statement.
    """
    clock, waits, recording = [1000.0], [], [True]
    connect = sqlite3.connect

    class Timed(sqlite3.Connection):
        """Advance the controlled clock at every statement that could wait."""

        pending: float | None = None

        def execute(self, sql: str, *args: Any) -> sqlite3.Cursor:
            """Record the wait set for this statement and charge the statement's cost."""
            if recording[0]:
                wait, self.pending = self.pending, None
                if sql.startswith("PRAGMA busy_timeout="):
                    self.pending = int(sql.partition("=")[2]) / 1000
                elif sql.startswith("PRAGMA synchronous"):
                    clock[0] += setup
                elif sql.startswith(("SELECT raw_state", "BEGIN", "COMMIT")):
                    if wait is not None:
                        step = {"SELECT": "read", "BEGIN": "begin", "COMMIT": "commit"}
                        waits.append((step[sql.split()[0]], wait))
                    clock[0] += cost
            return super().execute(sql, *args)

    def timed(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        """Record the wait this connection opens with."""
        if recording[0]:
            waits.append(("open", kwargs["timeout"]))
        return connect(*args, factory=Timed, **kwargs)

    monkeypatch.setattr(MODULE, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(MODULE, "CACHE_LOCK_WAIT_SECONDS", 1.0)
    monkeypatch.setattr(MODULE.sqlite3, "connect", timed)
    return waits, recording


@pytest.mark.parametrize("changed", [False, True])
def test_one_allowance_spans_every_step_of_a_lookup(
    world: World, monkeypatch: pytest.MonkeyPatch, changed: bool,
) -> None:
    """Read, BEGIN, COMMIT and a second attempt each get only what the earlier ones left."""
    producer, _, _, _, adapter, signed = world
    reader, writer = adapter(), adapter()
    reader.refresh(*signed())
    producer.append_revocation("grant", "late", signer=Signer())
    newer = signed()
    waits, recording = recorded_waits(reader, monkeypatch, 0.125)

    def publish() -> None:
        """Publish a newer snapshot without counting the writer's own waits."""
        recording[0] = False
        writer.refresh(*newer)
        recording[0] = True

    if changed:
        refresh_between_prewarm_and_decision(reader, monkeypatch, [publish])
    assert reader.revoked("late", ISSUER) is changed
    first = [("open", 1.0), ("read", 1.0), ("open", 0.875), ("begin", 0.875), ("commit", 0.75)]
    second = [("open", 0.625), ("read", 0.625), ("open", 0.5), ("begin", 0.5), ("commit", 0.375)]
    assert waits == (first + second if changed else first)
    assert reader._lookup_wait.left is None


@pytest.mark.parametrize(("cost", "left"), [(0.625, 0.375), (2.0, 0.0)])
def test_commit_gets_what_begin_left_of_each_transaction(
    world: World, monkeypatch: pytest.MonkeyPatch, cost: float, left: float,
) -> None:
    """Outside a lookup each transaction has one limit for BEGIN and COMMIT together."""
    lookup = world[4]()
    waits, _ = recorded_waits(lookup, monkeypatch, cost)
    for _ in range(2):
        with lookup._transaction():
            pass
    assert waits == [("open", 1.0), ("begin", 1.0), ("commit", left)] * 2


@pytest.mark.parametrize(("setup", "read", "opened", "begin", "commit"), [
    (0.25, 0.75, 0.625, 0.375, 0.25), (2.0, 0.0, 0.0, 0.0, 0.0),
])
def test_connection_setup_leaves_begin_and_read_only_the_remainder(
    world: World, monkeypatch: pytest.MonkeyPatch,
    setup: float, read: float, opened: float, begin: float, commit: float,
) -> None:
    """Time spent setting a connection up is not offered again to the statement after it."""
    _, _, _, _, adapter, signed = world
    reader = adapter()
    reader.refresh(*signed())
    waits, _ = recorded_waits(reader, monkeypatch, 0.125, setup)
    assert reader.revoked("safe", ISSUER) is False
    assert waits == [("open", 1.0), ("read", read), ("open", opened),
                     ("begin", begin), ("commit", commit)]


def test_commit_blocked_by_a_reader_fails_closed_and_frees_the_turn(world: World) -> None:
    """A COMMIT timeout refuses the lookup, rolls back and leaves the cache usable."""
    _, _, now, _, adapter, signed = world
    lookup = adapter()
    lookup.refresh(*signed())
    query = "SELECT at FROM observed_clock"
    with closing(sqlite3.connect(lookup.cache_path, isolation_level=None)) as other:
        other.execute("BEGIN")
        before = other.execute(query).fetchone()
        now[0] += timedelta(seconds=1)
        unavailable(lookup)
        with pytest.raises(sqlite3.OperationalError) as caught:
            with lookup._transaction() as db:
                db.execute("UPDATE observed_clock SET at=?", (wire.timestamp(now[0]),))
        assert caught.value.sqlite_errorcode == sqlite3.SQLITE_BUSY
        with lookup._gate.turn(0):
            pass
        other.execute("ROLLBACK")
        assert other.execute(query).fetchone() == before
    assert lookup.revoked("safe", ISSUER) is False


def test_a_large_write_takes_no_exclusive_lock_before_commit(world: World) -> None:
    """A spilling page cache locks out readers, or waits for them, between BEGIN and COMMIT."""
    lookup = world[4]()
    query = "SELECT COUNT(*) FROM verified_snapshot"
    with lookup._transaction() as db:
        db.execute("INSERT INTO verified_snapshot VALUES ('other', x'', ?)",
                   (b"x" * (8 * 1024 * 1024),))
        # Only an exclusive or pending lock refuses a new reader, and both mean waiting.
        with closing(sqlite3.connect(lookup.cache_path, timeout=0)) as other:
            assert other.execute(query).fetchone() == (0,)
