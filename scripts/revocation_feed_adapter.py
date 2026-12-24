"""Caller-fed authenticated revocation catch-up; no transport or serving activation.

Each instance starts unavailable and needs an explicit successful ``refresh``. Keep its
dedicated cache with the same attempt store across restarts; neither database may be
restored independently to an older backup. The cache is not an effect/approval authority.
Refreshes serialize across processes with BEGIN IMMEDIATE. Store acknowledgements commit
before cache freshness: interruption can leave denials ahead, never freshness ahead.

Lookups reuse an earlier full verification only while the exact cached bytes (SHA-256 and
length of both the signed state and the feed) and the current trusted public key for every
key identifier that signed them are unchanged. The reuse record lives only in this process's
memory: a restart, a failed refresh or any byte change forces a full signature and chain
replay. A detected trust change refuses the current operation; later operations reverify.
Freshness and the clock high-water mark are still checked per lookup.

Instances in one process that share a cache file take turns before touching it, because
SQLite's own lock wait sleeps and polls, which is slow at the default Windows timer
resolution. The turn is only an optimization: BEGIN IMMEDIATE still serializes processes.
One lookup has one lock-wait allowance, shared by its cache read, its queueing, SQLite's
BEGIN and COMMIT and any second attempt. SQLite sleeps in steps that can run past it.
"""
from __future__ import annotations

import json
import hashlib
import logging
import os
import sqlite3
import threading
import time
import weakref
from collections import OrderedDict
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from orama.graph.dispatch_attempts import SqliteAttemptStore
from orama.graph.final_boundary import RevocationUnavailable
from phylax import dispatch_wire as wire
from phylax.revocation_publication import (
    DEFAULT_MAX_STATE_AGE_SECONDS,
    MAX_STATE_BYTES,
    CombinedRevocationLookup,
    PublicationRefused,
    VerifiedState,
    verify_state,
    verify_state_against_chain,
)

_LOG = logging.getLogger(__name__)

# Lock wait for one whole lookup, or for each separate cache access of a refresh. It covers
# queueing here plus SQLite's own lock wait, not signature work or a shared snapshot replay.
# It is what SQLite is asked for; its sleeps can last longer, above all on Windows.
CACHE_LOCK_WAIT_SECONDS = 0.1


class _SnapshotChanged(RevocationUnavailable):
    """The cached bytes under the lock are not the ones verified before taking it."""


class _CacheGate:
    """Let one thread at a time touch a cache file, waking the next as soon as it is free."""

    def __init__(self) -> None:
        """Start free, with no refresh in progress."""
        self.reset()

    def reset(self) -> None:
        """Forget every holder and waiter; only valid while no other thread can exist."""
        self._changed = threading.Condition(threading.Lock())
        self._holder: object | None = None
        self._refreshing = False

    @contextmanager
    def turn(self, limit: float, *, read: bool = False) -> Iterator[float]:
        """Hold the cache's turn; yield what is left of ``limit`` or raise SQLite's busy error.

        A ``read`` passes straight through while a refresh holds the turn. A refresh keeps its
        transaction open while the attempt store ingests events, and SQLite allows reads
        during that time, so queueing them would only make every lookup wait.
        """
        deadline = time.monotonic() + limit
        mine = object()
        try:
            with self._changed:
                if not self._changed.wait_for(
                        lambda: self._holder is None or (read and self._refreshing), limit):
                    raise _busy_error()
                if self._holder is None:
                    self._holder = mine
            yield max(0.0, deadline - time.monotonic())
        finally:
            self._release(mine)

    @contextmanager
    def refreshing(self) -> Iterator[None]:
        """Mark the current turn as a refresh so waiting and later reads can pass it."""
        with self._changed:
            self._refreshing = True
            self._changed.notify_all()
        try:
            yield
        finally:
            with self._changed:
                self._refreshing = False

    def _release(self, mine: object) -> None:
        """Free the turn only if ``mine`` holds it; wake a waiter whenever it is free."""
        with self._changed:
            if self._holder is mine:
                self._holder = None
            if self._holder is None:
                self._changed.notify()


def _busy_error() -> sqlite3.OperationalError:
    """Build the error SQLite raises for the same condition, including its code."""
    error = sqlite3.OperationalError("database is locked")
    error.sqlite_errorcode, error.sqlite_errorname = sqlite3.SQLITE_BUSY, "SQLITE_BUSY"
    return error


def _allow_wait(db: sqlite3.Connection, seconds: float) -> None:
    """Let the next statement wait at most ``seconds``, rounded down; zero means one attempt."""
    db.execute(f"PRAGMA busy_timeout={int(max(0.0, seconds) * 1000)}")


_GATES: weakref.WeakValueDictionary[tuple[int, int] | str, _CacheGate] = weakref.WeakValueDictionary()
_GATES_LOCK = threading.Lock()


def _reset_gates_in_child() -> None:
    """Free every queue after a fork: the threads that held them do not exist in the child.

    Gates are reset in place because live adapters keep a reference to theirs.
    """
    global _GATES_LOCK
    _GATES_LOCK = threading.Lock()
    for gate in list(_GATES.values()):
        gate.reset()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_gates_in_child)


def _gate_for(cache_path: Path) -> _CacheGate:
    """Return this process's one gate for an existing cache file, whatever name opened it.

    The file's own identity covers hard links and Windows extended-length paths. Without
    one, the resolved path is used; two gates for one file only cost speed, never safety.
    """
    key: tuple[int, int] | str = os.path.normcase(os.path.realpath(cache_path))
    try:
        info = os.stat(cache_path)
        if info.st_ino:
            key = (info.st_dev, info.st_ino)
    except OSError:
        pass
    with _GATES_LOCK:
        gate = _GATES.get(key)
        if gate is None:
            gate = _GATES[key] = _CacheGate()
        return gate


class _IssuerKeys:
    """Bind producer verification primitives to one trusted issuer namespace."""

    def __init__(self, issuer_id: str, public_key_for: Callable[[str, str], bytes | None]) -> None:
        """Retain only the caller's scoped resolver, never keys from input."""
        self.issuer_id, self._public_key_for = issuer_id, public_key_for
        self._watched = threading.local()

    def watch(self) -> None:
        """Start noting, for this thread, whether any trusted answer is missing or changes."""
        self._watched.answers, self._watched.doubted = {}, False

    def doubted(self) -> bool:
        """Return True if this thread saw doubtful trust since it last called ``watch``."""
        return self._watched.doubted

    def public_key(self, key_id: str) -> bytes | None:
        """Resolve a correctly sized public key in the configured issuer scope."""
        try:
            key = self._public_key_for(self.issuer_id, key_id)
        except BaseException:
            self._watched.doubted = True
            raise
        key = key if isinstance(key, bytes) and len(key) == 32 else None
        answers = getattr(self._watched, "answers", None)
        if key is None or (answers is not None and answers.setdefault(key_id, key) != key):
            self._watched.doubted = True
        return key

    def verify_event(self, key_id: str, digest: str, signature: str) -> bool:
        """Verify the producer event domain for the existing store ingestion API."""
        key = self.public_key(key_id)
        return key is not None and wire.verify_event(key, digest, signature)


class _SnapshotMemo:
    """One instance's record that exact cached bytes fully verified under exact trust.

    ``trust`` pairs every signing key identifier of the snapshot with the public key the
    trusted resolver returned for it, sampled both before and after the full verification.
    A plain slotted class (not a dataclass) so the adapter also loads from a file spec.
    """

    __slots__ = ("raw_sha256", "raw_length", "feed_sha256", "feed_length", "trust", "state")

    def __init__(
        self, raw: bytes, feed: bytes, trust: tuple[tuple[str, bytes], ...], state: VerifiedState,
    ) -> None:
        """Bind the digest and length of both byte strings to the trust and verified state."""
        self.raw_sha256, self.raw_length = hashlib.sha256(raw).digest(), len(raw)
        self.feed_sha256, self.feed_length = hashlib.sha256(feed).digest(), len(feed)
        self.trust, self.state = trust, state

    def matches(self, raw: bytes, feed: bytes) -> bool:
        """Return True only for byte-identical cached state and feed."""
        return (len(raw) == self.raw_length and len(feed) == self.feed_length
                and hashlib.sha256(raw).digest() == self.raw_sha256
                and hashlib.sha256(feed).digest() == self.feed_sha256)


class _PreparedEventVerifier:
    """Use private successful crypto evidence while resampling live issuer trust."""

    def __init__(
        self, issuer: str, entries: frozenset[tuple[str, str, bytes, str, str]],
        trust: tuple[tuple[str, bytes], ...],
        sample: Callable[[Sequence[str]], tuple[tuple[str, bytes], ...] | None],
    ) -> None:
        """Freeze this operation's evidence so later eviction cannot mutate it."""
        self._issuer, self._entries, self._trust, self._sample = issuer, entries, trust, sample
        self._public = dict(trust)

    def verify_event(self, key_id: str, digest: str, signature: str) -> bool:
        """Refuse changed trust; misses never run cryptography under the store lock."""
        public = self._public.get(key_id)
        if public is not None and self._sample([key_id]) != ((key_id, public),):
            raise RevocationUnavailable("issuer key trust changed")
        return public is not None and (self._issuer, key_id, public, digest, signature) in self._entries


class RevocationFeedAdapter:
    """Explicit bounded full-feed refresh and retryable-unavailable RevocationLookup.

    ``approval_ref_for(grant_id, issuer_id)`` must be a quick trusted read, not an
    approval-consumption callback or an attempt-store call. None means undeclared;
    only the trusted callback can assert the empty single-approval reference.
    All verification/IO errors propagate from ``refresh``. ``revoked`` returns True only for a
    confirmed revocation or undeclared approval; a transient refresh or trusted-read failure raises
    ``RevocationUnavailable`` so the final boundary can deny this call without terminally burning
    an otherwise authorized attempt.
    """

    def __init__(
        self, cache_path: str | Path, *, store: SqliteAttemptStore, issuer_id: str,
        public_key_for: Callable[[str, str], bytes | None], clock: Callable[[], datetime],
        approval_ref_for: Callable[[str, str], str | None] | None = None,
        max_events: int = 4096, max_feed_bytes: int = 8 * 1024 * 1024,
        max_age_seconds: int = DEFAULT_MAX_STATE_AGE_SECONDS,
    ) -> None:
        """Open the dedicated durable cache without refreshing or activating it."""
        wire.validate_identifier("issuer_id", issuer_id)
        if not callable(public_key_for) or not callable(clock):
            raise ValueError("trusted issuer resolver and clock required")
        if approval_ref_for is not None and not callable(approval_ref_for):
            raise ValueError("approval reference must be a trusted callback")
        for limit in (max_events, max_feed_bytes, max_age_seconds):
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError("limits must be positive integers")
        if max_age_seconds > DEFAULT_MAX_STATE_AGE_SECONDS:
            raise ValueError("state age exceeds producer ceiling")
        if str(cache_path) == ":memory:" or "mode=memory" in str(cache_path):
            raise ValueError("cache requires a durable dedicated file")
        self.cache_path = Path(cache_path)
        self._lookup_wait = threading.local()
        self._preparation = threading.local()
        self._store, self._issuer, self._clock = store, issuer_id, clock
        self._keys = _IssuerKeys(issuer_id, public_key_for)
        self._approval = approval_ref_for
        self._max_events, self._max_bytes, self._max_age = max_events, max_feed_bytes, max_age_seconds
        self._ready = False
        self._snapshot_memo: _SnapshotMemo | None = None
        self._prewarm_lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._crypto_lock = threading.Lock()
        self._event_crypto: OrderedDict[tuple[str, str, bytes, str, str], None] = OrderedDict()
        with closing(self._connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS verified_snapshot ("
                       "issuer_id TEXT PRIMARY KEY, raw_state BLOB NOT NULL, feed BLOB NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS observed_clock ("
                       "singleton INTEGER PRIMARY KEY CHECK(singleton=1), at TEXT NOT NULL)")
        # Only now is the file sure to exist, so its identity can name the queue.
        self._gate = _gate_for(self.cache_path)

    def _connect(self, timeout: float | None = None) -> sqlite3.Connection:
        """Open a fully synchronous connection with a bounded lock wait."""
        # A lookup may run with the store lock held. Bound cache lock waits so a
        # simultaneous refresh (cache -> store) fails closed instead of deadlocking.
        wait = CACHE_LOCK_WAIT_SECONDS if timeout is None else timeout
        db = sqlite3.connect(self.cache_path, timeout=wait, isolation_level=None)
        db.execute("PRAGMA synchronous=FULL")
        return db

    def _wait_left(self) -> float:
        """Return the lock wait this thread may still use: its lookup's rest, or a full one."""
        left = getattr(self._lookup_wait, "left", None)
        return CACHE_LOCK_WAIT_SECONDS if left is None else left

    def _charge_wait(self, limit: float, started: float) -> None:
        """Take the time since ``started`` off this thread's lookup, if it is in one."""
        if getattr(self._lookup_wait, "left", None) is not None:
            self._lookup_wait.left = max(0.0, limit - (time.monotonic() - started))

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialize cache writers and always roll back interrupted work.

        BEGIN and COMMIT share one lock wait; the caller's work between them is not counted.
        """
        limit, started = self._wait_left(), time.monotonic()
        with self._gate.turn(limit) as left, closing(self._connect(left)) as db:
            # A large write must not spill: that would wait for readers before COMMIT.
            # SQLite ignores this setting once a transaction is open.
            db.execute("PRAGMA cache_spill=OFF")
            try:
                # Connection setup can itself wait, so ask for only what is still left.
                _allow_wait(db, limit - (time.monotonic() - started))
                db.execute("BEGIN IMMEDIATE")
            finally:
                self._charge_wait(limit, started)
            commit_wait = max(0.0, limit - (time.monotonic() - started))
            try:
                yield db
                self._commit(db, commit_wait)
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    def _commit(self, db: sqlite3.Connection, limit: float) -> None:
        """Commit, waiting for readers only as long as ``limit``; zero means one attempt."""
        _allow_wait(db, limit)
        started = time.monotonic()
        try:
            db.execute("COMMIT")
        finally:
            self._charge_wait(limit, started)

    def _read_snapshot(self) -> tuple[Any, Any] | None:
        """Read the raw cached snapshot row without verifying it or taking the write lock.

        Inside a lookup, the time this takes is charged to that lookup's one lock wait.
        """
        limit, started = self._wait_left(), time.monotonic()
        try:
            with self._gate.turn(limit, read=True) as left, closing(self._connect(left)) as db:
                _allow_wait(db, limit - (time.monotonic() - started))
                return db.execute("SELECT raw_state, feed FROM verified_snapshot WHERE issuer_id=?",
                                  (self._issuer,)).fetchone()
        finally:
            self._charge_wait(limit, started)

    def _observe_time(self) -> datetime:
        """Durably observe time even when subsequent verification refuses stale input."""
        with self._transaction() as db:
            now = self._clock()
            stamp = wire.timestamp(now)
            self._check_time(db, now)
            db.execute("INSERT INTO observed_clock VALUES (1, ?) "
                       "ON CONFLICT(singleton) DO UPDATE SET at=excluded.at", (stamp,))
        return now

    @staticmethod
    def _check_time(db: sqlite3.Connection, now: datetime) -> None:
        """Reject a clock reading below the durable observation high-water mark."""
        row = db.execute("SELECT at FROM observed_clock WHERE singleton=1").fetchone()
        if row and now < wire.parse_timestamp(row[0]):
            raise ValueError("clock rollback")

    def _copy_feed(self, events: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], bytes]:
        """Bound and detach caller-owned events using the producer canonical encoder."""
        if not isinstance(events, Sequence) or len(events) > self._max_events:
            raise ValueError("complete feed exceeds event bound")
        chunks, size = [], 2
        if size > self._max_bytes:
            raise ValueError("complete feed exceeds byte bound")
        for event in events:
            chunk = wire.canonical_bytes(event)
            if len(chunk) > wire.MAX_WIRE_BYTES:
                raise ValueError("event exceeds wire bound")
            size += len(chunk) + bool(chunks)
            if size > self._max_bytes:
                raise ValueError("complete feed exceeds byte bound")
            chunks.append(chunk)
        raw = b"[" + b",".join(chunks) + b"]"
        return json.loads(raw), raw

    def _verify(self, raw: bytes, events: list[dict[str, Any]], now: datetime) -> VerifiedState:
        """Verify issuer signature, freshness, complete head and replayed summary."""
        state = verify_state(raw, resolver=self._keys, issuer_id=self._issuer,
                             now=now, max_age_seconds=self._max_age)
        # Explicit genesis checks also support the producer's original R3 main API.
        if state.head_version != len(events) or (events and events[0].get("version") != 1):
            raise ValueError("feed must be complete from genesis")
        # The producer verifies signatures, genesis, exact head and replayed summary.
        verify_state_against_chain(state, events, resolver=self._keys)
        return state

    def _prepare_ingest_verifier(
        self, events: Sequence[Mapping[str, Any]], trust: tuple[tuple[str, bytes], ...],
    ) -> _PreparedEventVerifier:
        """Prepare bounded exact event evidence outside cache and store write locks."""
        if len(events) > self._max_events or self._trust([key for key, _ in trust]) != trust:
            raise RevocationUnavailable("unavailable event verification trust")
        public = dict(trust)
        entries: set[tuple[str, str, bytes, str, str]] = set()
        for event in events:
            key_id, digest, signature = (event[name] for name in ("issuer_key_id", "event_digest", "signature"))
            key = public.get(key_id)
            if key is None:
                raise RevocationUnavailable("event key unavailable")
            entry = (self._issuer, key_id, key, digest, signature)
            with self._crypto_lock:
                known = entry in self._event_crypto
            if not known and not wire.verify_event(key, digest, signature):
                raise RevocationUnavailable("event signature unavailable")
            entries.add(entry)
            with self._crypto_lock:
                self._event_crypto[entry] = None
                self._event_crypto.move_to_end(entry)
                while len(self._event_crypto) > self._max_events:
                    self._event_crypto.popitem(last=False)
        if self._trust([key for key, _ in trust]) != trust:
            raise RevocationUnavailable("issuer key trust changed")
        return _PreparedEventVerifier(self._issuer, frozenset(entries), trust, self._trust)

    def _prepare_previous_snapshot(self) -> _SnapshotMemo | None:
        """Authenticate old bytes outside locks solely for historical antirollback."""
        row = self._read_snapshot()
        if row is None:
            return None
        raw, feed = row
        if not isinstance(raw, bytes) or not isinstance(feed, bytes):
            raise ValueError("cache holds non-byte values")
        if len(raw) > MAX_STATE_BYTES or len(feed) > self._max_bytes:
            raise ValueError("cache exceeds bounds")
        if self._snapshot_memo is not None and self._snapshot_memo.matches(raw, feed):
            return self._snapshot_memo
        events, canonical = self._copy_feed(json.loads(feed))
        if canonical != feed:
            raise ValueError("noncanonical cached feed")
        at = wire.parse_timestamp(json.loads(raw)["body"]["generated_at"])
        _, memo = self._verify_and_remember(raw, feed, events, at)
        return memo

    def _trust(self, key_ids: Sequence[str]) -> tuple[tuple[str, bytes], ...] | None:
        """Sample current trusted keys for ``key_ids``; None if any is no longer trusted."""
        sampled = []
        for key_id in key_ids:
            try:
                key = self._keys.public_key(key_id)
            except Exception as exc:
                raise RevocationUnavailable("issuer key resolver unavailable") from exc
            if key is None:
                return None
            sampled.append((key_id, key))
        return tuple(sampled)

    def _verify_and_remember(
        self, raw: bytes, feed: bytes, events: list[dict[str, Any]], at: datetime,
    ) -> tuple[VerifiedState, _SnapshotMemo | None]:
        """Fully verify, returning a reuse record only if trust was stable throughout."""
        try:
            key_ids = sorted({str(json.loads(raw)["issuer_key_id"])}
                             | {str(event.get("issuer_key_id")) for event in events})
        except (ValueError, KeyError, TypeError):
            # Malformed input: let the producer verifier raise its own refusal.
            return self._verify(raw, events, at), None
        before = self._trust(key_ids)
        state = self._verify(raw, events, at)
        after = self._trust(key_ids)
        if before is None or before != after:
            raise RevocationUnavailable("unstable or untrusted key trust during verification")
        return state, _SnapshotMemo(raw, feed, after, state)

    def _require_fresh(self, state: VerifiedState, at: datetime) -> None:
        """Apply the producer freshness rule verify_state applies; raise when stale or future."""
        CombinedRevocationLookup(state, clock=lambda: at, max_age_seconds=self._max_age).reason("", None)

    def _cached(
        self, db: sqlite3.Connection, *, now: datetime | None = None,
    ) -> VerifiedState | None:
        """Return the cached snapshot if its exact bytes and trust were verified before locking.

        It never replays a snapshot itself, because its caller holds the cache write lock.
        Historical signature verification (``now`` None) is ONLY for antirollback comparison.
        Every allow lookup and new refresh separately verifies freshness with current time.
        """
        row = db.execute("SELECT raw_state, feed FROM verified_snapshot WHERE issuer_id=?",
                         (self._issuer,)).fetchone()
        if row is None:
            return None
        raw, feed = row
        if not isinstance(raw, bytes) or not isinstance(feed, bytes):
            raise ValueError("cache holds non-byte values")
        if len(raw) > MAX_STATE_BYTES or len(feed) > self._max_bytes:
            raise ValueError("cache exceeds bounds")
        memo = self._snapshot_memo
        if memo is not None and memo.matches(raw, feed):
            if self._trust([key_id for key_id, _ in memo.trust]) != memo.trust:
                self._snapshot_memo = None
                raise RevocationUnavailable("issuer key trust changed")
            if now is not None:
                self._require_fresh(memo.state, now)
            return memo.state
        if self._snapshot_memo is memo:
            self._snapshot_memo = None
        raise _SnapshotChanged("cached snapshot changed after preparation")

    def _prewarm(self, now: datetime) -> None:
        """Fully verify a changed cached snapshot before taking the cache write lock.

        It installs a reuse record bound to the exact bytes and trust it verified; the locked
        lookup still rechecks bytes, trust, clock and freshness. A snapshot that does not
        verify raises. Unless trust was in doubt, it first notes for this thread which bytes
        failed. A failed read does not raise, because the locked path reads again.
        Concurrent lookups of one instance share a single replay (single flight): the others
        wait for it and then find its record. The read happens before joining that line, so
        callers wait for a busy cache together and never one after another.
        """
        seen = self._snapshot_memo
        try:
            row = self._read_snapshot()
        except sqlite3.Error:
            return
        if row is None or not isinstance(row[0], bytes) or not isinstance(row[1], bytes):
            return
        raw, feed = row
        if seen is not None and seen.matches(raw, feed):
            return
        with self._prewarm_lock:
            memo = self._snapshot_memo
            if memo is not None and (memo is not seen or memo.matches(raw, feed)):
                # Someone verified a snapshot since this read; the locked path checks its bytes.
                return
            self._keys.watch()
            try:
                if len(raw) > MAX_STATE_BYTES or len(feed) > self._max_bytes:
                    raise ValueError("cache exceeds bounds")
                events, canonical = self._copy_feed(json.loads(feed))
                if canonical != feed:
                    raise ValueError("noncanonical cached feed")
                _, self._snapshot_memo = self._verify_and_remember(raw, feed, events, now)
            except RevocationUnavailable:
                self._snapshot_memo = None
                raise
            except Exception:
                if not self._keys.doubted():
                    self._preparation.failed = (raw, feed)
                raise

    def _replaced(self, db: sqlite3.Connection, failed: tuple[bytes, bytes]) -> bool:
        """Return True only if the cached row now holds byte strings other than ``failed``.

        A missing or non-byte row is not a replacement, so the earlier refusal stands.
        """
        row = db.execute("SELECT raw_state, feed FROM verified_snapshot WHERE issuer_id=?",
                         (self._issuer,)).fetchone()
        return row is not None and all(isinstance(value, bytes) for value in row) and row != failed

    def _final_time(
        self, db: sqlite3.Connection, started: datetime, state: VerifiedState,
    ) -> datetime | None:
        """Recheck time after verification and retain forward observations on refusal."""
        now = self._clock()
        stamp = wire.timestamp(now)
        if now < started:
            return None
        self._check_time(db, now)
        db.execute("UPDATE observed_clock SET at=? WHERE singleton=1", (stamp,))
        try:
            CombinedRevocationLookup(state, clock=lambda: now, max_age_seconds=self._max_age).reason("", None)
        except PublicationRefused:
            return None
        return now

    def refresh(self, raw_state: bytes, events: Sequence[Mapping[str, object]]) -> None:
        """Verify a complete signed snapshot, catch up store acks, then publish freshness.

        Call outside any attempt-store transaction. Replays use ingest_events' existing
        ack/digest authority, not a second cursor. Failed refresh makes this instance
        unavailable until another complete successful refresh.
        """
        with self._refresh_lock:
            self._ready = False
            try:
                self._refresh_locked(raw_state, events)
            except BaseException:
                self._snapshot_memo = None
                with self._crypto_lock:
                    self._event_crypto.clear()
                raise
            self._ready = True

    def _refresh_locked(self, raw_state: bytes, events: Sequence[Mapping[str, object]]) -> None:
        """Run one refresh under the instance refresh lock; the caller publishes readiness."""
        now = self._observe_time()
        if not isinstance(raw_state, (bytes, bytearray)) or len(raw_state) > MAX_STATE_BYTES:
            raise ValueError("state exceeds byte bound or is not bytes")
        raw = bytes(raw_state)
        chain, feed = self._copy_feed(events)
        # Full replay of the caller's input happens before the cache write lock; trust is
        # resampled under the lock and any detected change refuses the refresh.
        state, memo = self._verify_and_remember(raw, feed, chain, now)
        if memo is None:
            raise RevocationUnavailable("unavailable verified feed trust")
        prepared = self._prepare_ingest_verifier(chain, memo.trust)
        self._snapshot_memo = self._prepare_previous_snapshot()
        with self._transaction() as db, self._gate.refreshing():
            locked_now = self._clock()
            wire.timestamp(locked_now)
            if locked_now < now:
                raise ValueError("clock rollback during refresh")
            now = locked_now
            self._check_time(db, now)
            if self._trust([key_id for key_id, _ in memo.trust]) != memo.trust:
                raise RevocationUnavailable("issuer key trust changed")
            self._require_fresh(state, now)
            old = self._cached(db)
            if old:
                if state.head_version < old.head_version or state.generated_at < old.generated_at:
                    raise ValueError("state rollback")
                prefix = chain[old.head_version - 1]["event_digest"] if old.head_version else wire.GENESIS_EVENT_DIGEST
                if prefix != old.head_event_digest:
                    raise ValueError("state fork")
            if self._store.is_diverged(self._issuer):
                raise ValueError("attempt store diverged")
            if self._store.acked_through(self._issuer) > state.head_version:
                raise ValueError("snapshot behind acknowledged events")
            self._store.ingest_events(self._issuer, chain, prepared)
            if (self._store.acked_through(self._issuer) != state.head_version
                    or self._store.is_diverged(self._issuer)):
                raise ValueError("event acknowledgement incomplete")
            if self._trust([key_id for key_id, _ in memo.trust]) != memo.trust:
                raise RevocationUnavailable("issuer key trust changed")
            fresh = self._final_time(db, now, state) is not None
            if fresh:
                # This commit must be last. On failure existing store denials survive.
                db.execute("INSERT INTO verified_snapshot VALUES (?, ?, ?) "
                           "ON CONFLICT(issuer_id) DO UPDATE SET "
                           "raw_state=excluded.raw_state, feed=excluded.feed",
                           (self._issuer, raw, feed))
        if not fresh:
            # Commit the clock observation, but never an expired snapshot.
            raise ValueError("state expired or clock regressed during refresh")
        # Installed only after the snapshot commit; reuse still rechecks bytes and trust.
        self._snapshot_memo = memo

    def revoked(self, grant_id: str, issuer_id: str) -> bool:
        """Return a confirmed decision or raise ``RevocationUnavailable`` for an unsafe read."""
        outer = getattr(self._lookup_wait, "left", None)
        self._lookup_wait.left = CACHE_LOCK_WAIT_SECONDS
        try:
            try:
                return self._revoked(grant_id, issuer_id)
            except _SnapshotChanged:
                # A refresh landed after the prewarm read. Replay its snapshot unlocked, once.
                return self._revoked(grant_id, issuer_id)
        finally:
            self._lookup_wait.left = outer

    def _revoked(self, grant_id: str, issuer_id: str) -> bool:
        """Decide one lookup within the lock wait its caller opened."""
        try:
            if issuer_id != self._issuer:
                return True
            if not self._ready:
                raise RevocationUnavailable("revocation feed has not completed a fresh refresh")
            wire.validate_identifier("grant_id", grant_id)
            deferred: Exception | None = None
            self._preparation.failed = None
            try:
                self._prewarm(self._clock())
            except Exception as error:  # noqa: BLE001 - retain refusal while time commits
                deferred = error
            # The bytes that are themselves at fault for ``deferred``; None if none or trust was.
            failed, self._preparation.failed = self._preparation.failed, None
            unavailable: str | None = None
            decision: bool | None = None
            with self._transaction() as db:
                now = self._clock()
                stamp = wire.timestamp(now)
                self._check_time(db, now)
                db.execute("INSERT INTO observed_clock VALUES (1, ?) "
                           "ON CONFLICT(singleton) DO UPDATE SET at=excluded.at", (stamp,))
                try:
                    if deferred is not None:
                        if failed is None or not self._replaced(db, failed):
                            raise deferred
                        raise _SnapshotChanged("cached snapshot replaced after it failed") from deferred
                    cached = self._cached(db, now=now)
                    if cached is None or not self._ready:
                        unavailable = "revocation feed is unavailable during refresh"
                    else:
                        approval = self._approval(grant_id, issuer_id) if self._approval else None
                        if approval is not None and not isinstance(approval, str):
                            unavailable = "trusted approval reference is unavailable"
                        else:
                            if approval:
                                wire.validate_identifier("approval_id", approval)
                            memo = self._snapshot_memo
                            if (memo is None or memo.state is not cached
                                    or self._trust([key for key, _ in memo.trust]) != memo.trust):
                                raise RevocationUnavailable("issuer key trust changed")
                            final = self._final_time(db, now, cached)
                            if final is None:
                                unavailable = "revocation feed became stale during lookup"
                            else:
                                lookup = CombinedRevocationLookup(
                                    cached, clock=lambda: final, max_age_seconds=self._max_age,
                                )
                                decision = lookup.reason(grant_id, approval) is not None
                except Exception as error:  # noqa: BLE001 - commit observed time, then refuse
                    deferred = error
            if deferred is not None:
                raise deferred
            if unavailable is not None:
                raise RevocationUnavailable(unavailable)
            if decision is None:
                raise RevocationUnavailable("revocation feed returned no decision")
            return decision
        except _SnapshotChanged:
            # Newer bytes are not a trust failure, so keep the verified event signatures.
            raise
        except RevocationUnavailable:
            with self._crypto_lock:
                self._event_crypto.clear()
            raise
        except Exception as error:  # noqa: BLE001 - fail closed on any unsafe read
            with self._crypto_lock:
                self._event_crypto.clear()
            _LOG.warning("revocation lookup failed closed: %s", type(error).__name__)
            raise RevocationUnavailable("revocation feed lookup failed") from None
