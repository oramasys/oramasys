"""Authoritative SQLite claim store: the controller's single claim-state writer (IC-1).

Every mutation runs in one ``BEGIN IMMEDIATE`` transaction that reads the idempotency row,
the task and the lease, applies compare-and-set updates, and writes the audit and outbox
rows that announce the change (IC-11, doc 68 section 4.1). A refusal rolls the mutation
back; only the controller clock high-water mark survives it, so a backward clock step can
never revive an expired lease.

This store does not authenticate. ``apply_admitted`` must be reached only through
``ControllerService``, which runs the transport and capability checks first (IC-3, IC-4).
Job-claim leases here are separate from the execution run leases in
``orama.graph.execution_guard``; the two share no table, epoch or token.
"""
from __future__ import annotations

import hmac
import itertools
import json
import os
import re
import secrets
import sqlite3
import stat
import time
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from orama.graph.private_store import (
    prepare_private_directory,
    prepare_private_store,
    safe_replace,
    validate_private_directory,
)
from orama.orchestrator_controller.envelope import (
    ClaimRequest,
    canonical_json,
    sha256_hex,
    validate_base_sha,
    validate_digest,
    validate_opaque_id,
    validate_source_ref,
)
from orama.orchestrator_controller.migrations import apply_migrations
from orama.orchestrator_controller.outbox import ALLOWLIST_DIGEST, OutboxEvent, build_redacted_payload
from orama.orchestrator_controller.refusals import REFUSAL_STATUS, ClaimRefused

Clock = Callable[[], datetime]
POLICY_VERSION = "controller-claim-policy-v1"
EFFECT_CLASSES: frozenset[str] = frozenset({"pure", "external"})
MIN_LEASE_TTL = timedelta(seconds=1)
MAX_LEASE_TTL = timedelta(days=1)
MAX_SWEEP_LIMIT = 10_000
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# IC-25: refusal audit records that could not be written under lock contention wait here,
# one file per record, until a write transaction moves them into ``audit``.
_SPOOL_SUFFIX = ".refusal-audit-spool"
_UNVERIFIED_GATE = threading.Lock()  # one per process, held briefly; never held with a store lock
_SPOOL_REJECTED = "rejected"  # subfolder for bad or foreign files; nothing in it is ever deleted
SPOOL_MAX_ENTRIES = 10_000  # with this many here and in ``rejected`` together, nothing more is spooled
SPOOL_DRAIN_LIMIT = 32  # most spooled files one write transaction reads
SPOOL_DRAIN_ROUNDS = 10_000  # default transaction bound of ``drain_refusal_spool``
_SPOOL_EVENT_ID = re.compile(r"event-[0-9a-f]{32}")
_SPOOL_KEYS = frozenset(
    {"store_id", "event_id", "actor", "action", "outcome", "policy_version", "occurred_at"}
)
_SPOOL_MAX_BYTES = 4096  # most the writer saves
_SPOOL_READ_MAX_BYTES = 65_536  # most the reader accepts: earlier code saved larger records
_MAX_ACTION_CHARS = 64  # a longer operation name is audited as ``unknown``
_SQLITE_INT_MAX = 2**63 - 1
_MICRO = timedelta(microseconds=1)
_READABLE_TABLES = frozenset(
    {"tasks", "leases", "idempotency", "outbox", "audit", "maintenance_owner",
     "controller_meta", "schema_migrations"}
)


def to_micros(moment: datetime) -> int:
    """Convert a timezone-aware datetime to integer microseconds since the Unix epoch."""
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError("controller clock must return timezone-aware datetimes")
    return (moment - _EPOCH) // _MICRO


def from_micros(value: int) -> datetime:
    """Convert integer microseconds since the Unix epoch back to an aware UTC datetime."""
    return _EPOCH + timedelta(microseconds=value)


@dataclass(frozen=True, slots=True)
class Admission:
    """Proof handed to the store; monotonic freshness starts before verification.

    When ``max_age`` is set both timestamps are required, and the monotonic
    timestamp must come from the same process clock used by this store.
    """

    principal_id: str
    expires_at: datetime | None = None
    policy_version: str = POLICY_VERSION
    verified_at: datetime | None = None
    max_age: timedelta | None = None
    verified_monotonic: float | None = None


@dataclass(frozen=True, slots=True)
class TaskView:
    """A read-only snapshot of one task row."""

    task_id: str
    state: str
    version: int
    source_ref: str
    expected_base_sha: str
    payload_digest: str
    effect_class: str
    result_digest: str | None
    failure_class: str | None


@dataclass(frozen=True, slots=True)
class ClaimReceipt:
    """The authoritative result of one committed transition (or its replay).

    ``lease_token`` is present only on a claim receipt and is excluded from ``repr``.
    """

    receipt_id: str
    operation: str
    task_id: str
    task_version: int
    task_state: str
    lease_id: str | None = None
    lease_token: str | None = field(default=None, repr=False)
    lease_expires_at: datetime | None = None
    result_digest: str | None = None
    failure_class: str | None = None
    replayed: bool = False

    def to_json(self) -> str:
        """Serialize the committed receipt for the private idempotency row."""
        body = {
            "receipt_id": self.receipt_id,
            "operation": self.operation,
            "task_id": self.task_id,
            "task_version": self.task_version,
            "task_state": self.task_state,
            "lease_id": self.lease_id,
            "lease_token": None,
            "lease_expires_at": None if self.lease_expires_at is None else to_micros(self.lease_expires_at),
            "result_digest": self.result_digest,
            "failure_class": self.failure_class,
        }
        return canonical_json(body)

    @classmethod
    def from_json(cls, text: str) -> ClaimReceipt:
        """Rebuild a stored receipt; the result is marked as a replay."""
        body: dict[str, Any] = json.loads(text)
        expires = body.pop("lease_expires_at")
        return cls(**body, lease_expires_at=None if expires is None else from_micros(expires), replayed=True)


@dataclass(frozen=True, slots=True)
class SpoolReport:
    """What is left beside the store after ``ControllerStore.drain_refusal_spool``."""

    remaining: int  # spooled records still waiting in the spool
    rejected: int  # files set aside in the spool's ``rejected`` subfolder
    other: int  # every other entry, such as a temporary file left by a crash


@dataclass(frozen=True, slots=True)
class UnverifiedRefusals:
    """The one audit record that callers without a verified transport share, and its repeats.

    ``event_id`` is ``None`` when no record waits for a review; then the other record fields
    are ``None`` too. ``actor`` is what the caller claimed, not a proven identity.
    ``suppressed`` counts later refusals this store instance did not write, in memory only.
    """

    event_id: str | None
    actor: str | None
    action: str | None
    outcome: str | None
    occurred_at: datetime | None
    suppressed: int


@dataclass(frozen=True, slots=True)
class RecoveryReceipt:
    """The result of expiring one lease under the controller clock rule."""

    task_id: str
    lease_id: str
    task_version: int
    disposition: str
    recovered_at: datetime


class ControllerStore:
    """The controller-owned SQLite database and its atomic transitions.

    One instance holds one connection guarded by a lock; SQLite's ``BEGIN IMMEDIATE``
    serializes writers across connections and processes. WAL with ``synchronous=FULL``.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        clock: Clock,
        lease_ttl: timedelta = timedelta(minutes=5),
        busy_timeout: float = 30.0,
    ) -> None:
        """Open (creating privately) the store, apply reviewed migrations and read its identity.

        ``clock`` is the controller's only time source and must return aware datetimes.
        ``lease_ttl`` bounds every claim and renewal; it must lie between one second and one
        day. ``busy_timeout`` is how long a writer waits for SQLite's write lock before the
        request is refused ``controller.busy``.
        """
        if not isinstance(lease_ttl, timedelta) or not MIN_LEASE_TTL <= lease_ttl <= MAX_LEASE_TTL:
            raise ValueError("lease_ttl must be between one second and one day")
        if isinstance(busy_timeout, bool) or not isinstance(busy_timeout, (int, float)) or busy_timeout <= 0:
            raise ValueError("busy_timeout must be a positive number of seconds")
        self._clock = clock
        self._ttl = lease_ttl // _MICRO
        self._lock = threading.Lock()
        prepared = prepare_private_store(path)
        self._spool = prepared.with_name(prepared.name + _SPOOL_SUFFIX)
        self._spool_deferred: dict[str, None] = {}  # unreadable just now; retried, oldest first
        self._unverified_suppressed: tuple[str | None, int] = (None, 0)  # event id, repeats
        self._spool_stuck: set[str] = set()  # bad files that could not be moved aside
        self._db = sqlite3.connect(
            str(prepared), isolation_level=None, check_same_thread=False, timeout=float(busy_timeout)
        )
        try:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            apply_migrations(self._db, to_micros(clock()))
            # In WAL mode a reader never waits for a writer. Guarded by ``_UNVERIFIED_GATE``.
            self._reader = sqlite3.connect(
                str(prepared), isolation_level=None, check_same_thread=False, timeout=1.0)
            self._reader.execute("PRAGMA query_only=ON")
            with self._tx() as db:
                db.execute(
                    "INSERT OR IGNORE INTO controller_meta (key, value) VALUES ('store_id', ?)",
                    (f"controller-store-{secrets.token_hex(16)}",),
                )
                self._store_id = str(
                    db.execute("SELECT value FROM controller_meta WHERE key = 'store_id'").fetchone()[0]
                )
        except BaseException:
            if hasattr(self, "_reader"):
                self._reader.close()
            self._db.close()
            raise

    # --- lifecycle and introspection ------------------------------------------------------

    @property
    def store_id(self) -> str:
        """Return this database's random opaque identity."""
        return self._store_id

    @property
    def lease_ttl(self) -> timedelta:
        """Return the configured lease time-to-live."""
        return timedelta(microseconds=self._ttl)

    def close(self) -> None:
        """Close the connections; uncommitted work is rolled back by SQLite."""
        with _UNVERIFIED_GATE:  # released before the wait for a running transaction
            self._reader.close()
        with self._lock:
            self._db.close()

    def pragmas(self) -> tuple[str, int]:
        """Return the journal mode and synchronous level in force."""
        with self._lock:
            mode = self._db.execute("PRAGMA journal_mode").fetchone()[0]
            sync = self._db.execute("PRAGMA synchronous").fetchone()[0]
        return str(mode).lower(), int(sync)

    def _read_all(self, table: str) -> list[tuple[Any, ...]]:
        """Return every row of a known table in rowid order (inspection and tests only)."""
        if table not in _READABLE_TABLES:
            raise ValueError("unknown controller table")
        with self._lock:
            return [tuple(row) for row in self._db.execute(f"SELECT * FROM {table} ORDER BY rowid")]

    def task(self, task_id: str) -> TaskView | None:
        """Return a snapshot of ``task_id`` or ``None`` when it was never declared."""
        with self._lock:
            row = self._db.execute(_TASK_SELECT, (task_id,)).fetchone()
        return None if row is None else TaskView(*row)

    # --- transactions ---------------------------------------------------------------------

    @contextmanager
    def _tx(self, first: str | None = None) -> Iterator[sqlite3.Connection]:
        """Run one ``BEGIN IMMEDIATE`` transaction; refuse ``controller.busy`` if it has no room.

        That is a lock timeout or a full disk: nothing was written and a later try can succeed.
        Any other SQLite error is raised as it is, because a failed commit may be uncertain.
        Spooled files are chosen before ``BEGIN`` so no directory is listed under the write lock.
        ``first`` names one spool file to import ahead of the backlog.
        """
        with self._lock:
            names = self._next_spool_names(first)
            try:
                self._db.execute("BEGIN IMMEDIATE")
                drained = self._drain_refusal_spool(self._db, names)
                yield self._db
                self._db.execute("COMMIT")
            except BaseException as error:
                with suppress(sqlite3.Error):  # SQLite itself already rolls back on a full disk
                    self._db.execute("ROLLBACK")
                if isinstance(error, sqlite3.OperationalError) and _is_retryable(error):
                    raise ClaimRefused("controller.busy") from error
                raise
            for path in drained:
                try:
                    path.unlink()  # a leftover is re-drained and ignored by its unique event id
                except FileNotFoundError:
                    pass
                except OSError:
                    self._spool_deferred[path.name] = None

    def _now(self, db: sqlite3.Connection) -> int:
        """Return the effective controller time and persist the monotonic high-water mark."""
        observed = to_micros(self._clock())
        row = db.execute("SELECT value FROM controller_meta WHERE key = 'clock_highwater'").fetchone()
        mark = int(row[0]) if row is not None else observed
        effective = max(observed, mark)
        if row is None or effective != mark:
            db.execute(
                "INSERT INTO controller_meta (key, value) VALUES ('clock_highwater', ?)"
                " ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (str(effective),),
            )
        return effective

    @contextmanager
    def _refusable(self, db: sqlite3.Connection) -> Iterator[None]:
        """Undo the work inside the block on ``ClaimRefused`` but keep earlier writes.

        The clock high-water mark is written before this block, so it commits even when
        the transition is refused.
        """
        db.execute("SAVEPOINT transition")
        try:
            yield
        except ClaimRefused:
            db.execute("ROLLBACK TO transition")
            db.execute("RELEASE transition")
            raise
        db.execute("RELEASE transition")

    def _commit_refusal(self, body: Callable[[sqlite3.Connection, int], ClaimReceipt]) -> ClaimReceipt:
        """Run ``body`` in a transaction; on refusal commit only the clock mark, then re-raise."""
        refusal: ClaimRefused | None = None
        receipt: ClaimReceipt | None = None
        with self._tx() as db:
            now = self._now(db)
            try:
                with self._refusable(db):
                    receipt = body(db, now)
            except ClaimRefused as error:
                refusal = error
        if refusal is not None:
            raise refusal
        assert receipt is not None
        return receipt

    # --- declaration ----------------------------------------------------------------------

    def declare_task(
        self,
        task_id: str,
        *,
        source_ref: str,
        expected_base_sha: str,
        payload_digest: str,
        effect_class: str = "pure",
    ) -> TaskView:
        """Declare a new pending task, or confirm an identical existing declaration.

        This is an in-process composition call, not a client operation. ``effect_class`` is
        ``pure`` (safe to reissue after expiry) or ``external`` (expiry holds it for
        reconciliation). Different content for an existing id is refused
        ``task.declaration_conflict``. Invalid values raise ``ValueError``.
        """
        validate_opaque_id(task_id, "task_id")
        validate_source_ref(source_ref)
        validate_base_sha(expected_base_sha)
        validate_digest(payload_digest, "payload_digest")
        if effect_class not in EFFECT_CLASSES:
            raise ValueError("effect_class must be 'pure' or 'external'")
        declared = (source_ref, expected_base_sha, payload_digest, effect_class)
        with self._tx() as db:
            now = self._now(db)
            row = db.execute(_TASK_SELECT, (task_id,)).fetchone()
            if row is None:
                db.execute(
                    "INSERT INTO tasks (task_id, state, version, source_ref, expected_base_sha,"
                    " payload_digest, effect_class, created_at, updated_at)"
                    " VALUES (?, 'pending', 1, ?, ?, ?, ?, ?, ?)",
                    (task_id, *declared, now, now),
                )
                row = db.execute(_TASK_SELECT, (task_id,)).fetchone()
        view = TaskView(*row)
        if (view.source_ref, view.expected_base_sha, view.payload_digest, view.effect_class) != declared:
            raise ClaimRefused("task.declaration_conflict")
        return view

    # --- admitted transitions -------------------------------------------------------------

    def apply_admitted(self, request: ClaimRequest, admission: Admission) -> ClaimReceipt:
        """Apply one admitted request atomically and return its receipt.

        Order inside the transaction: claim-scope idempotency (replay or
        ``idempotency.key_reused``), task existence, source line, then the operation's
        own preconditions. Only committed transitions record an idempotency row.
        """
        if admission.principal_id != request.principal:
            raise ClaimRefused("capability.principal_mismatch")
        digest = request.request_digest()

        def body(db: sqlite3.Connection, now: int) -> ClaimReceipt:
            """Decide and apply the transition inside the open transaction."""
            if admission.expires_at is not None and now >= to_micros(admission.expires_at):
                raise ClaimRefused("capability.expired")
            if admission.max_age is not None:
                tick = time.monotonic()
                if (admission.verified_at is None or admission.verified_monotonic is None
                    or now < to_micros(admission.verified_at)
                    or now >= to_micros(admission.verified_at.astimezone(UTC) + admission.max_age)
                    or tick < admission.verified_monotonic
                    or tick - admission.verified_monotonic >= admission.max_age.total_seconds()):
                    raise ClaimRefused("capability.unverifiable")
            stored = db.execute(
                "SELECT request_digest, receipt_json FROM idempotency"
                " WHERE principal_id = ? AND operation = ? AND idempotency_key = ?",
                (request.principal, request.operation, request.idempotency_key),
            ).fetchone()
            if stored is not None:
                if stored[0] != digest:
                    raise ClaimRefused("idempotency.key_reused")
                # A surviving schema-1 writer may have persisted a raw inline token.
                # Only the separately consumed replay row authorizes disclosure.
                receipt = replace(ClaimReceipt.from_json(str(stored[1])), lease_token=None)
                key = (request.principal, request.operation, request.idempotency_key)
                token = db.execute(
                    "SELECT token FROM replay_tokens WHERE principal_id = ? AND operation = ? AND idempotency_key = ?",
                    key,
                ).fetchone()
                if token is not None:
                    db.execute(
                        "DELETE FROM replay_tokens WHERE principal_id = ? AND operation = ? AND idempotency_key = ?",
                        key,
                    )
                    receipt = replace(receipt, lease_token=str(token[0]))
                return receipt
            row = db.execute(_TASK_SELECT, (request.task_id,)).fetchone()
            if row is None:
                raise ClaimRefused("task.unknown")
            task = TaskView(*row)
            if (task.source_ref, task.expected_base_sha) != (request.source_ref, request.expected_base_sha):
                raise ClaimRefused("task.source_mismatch")
            if request.operation == "claim":
                receipt = self._claim(db, request, task, now, admission)
            else:
                receipt = self._lease_operation(db, request, task, now, admission)
            db.execute(
                "INSERT INTO idempotency (principal_id, operation, idempotency_key, request_digest,"
                " receipt_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (request.principal, request.operation, request.idempotency_key, digest,
                 receipt.to_json(), now),
            )
            if receipt.lease_token is not None:
                db.execute(
                    "INSERT INTO replay_tokens (principal_id, operation, idempotency_key, token) VALUES (?, ?, ?, ?)",
                    (request.principal, request.operation, request.idempotency_key, receipt.lease_token),
                )
            return receipt

        return self._commit_refusal(body)

    def _claim(
        self, db: sqlite3.Connection, request: ClaimRequest, task: TaskView, now: int, admission: Admission
    ) -> ClaimReceipt:
        """Create the one active lease for a pending task and bump its version."""
        if task.state != "pending":
            raise ClaimRefused("task.already_claimed" if task.state == "claimed" else "task.not_claimable")
        if task.version != request.expected_task_version:
            raise ClaimRefused("task.version_conflict")
        version = task.version + 1
        lease_id = f"lease-{secrets.token_hex(16)}"
        token = secrets.token_urlsafe(32)
        expires = now + self._ttl
        _exactly_one(db.execute(
            "UPDATE tasks SET state = 'claimed', version = ?, updated_at = ?"
            " WHERE task_id = ? AND version = ? AND state = 'pending'",
            (version, now, task.task_id, task.version),
        ))
        db.execute(
            "INSERT INTO leases (lease_id, task_id, principal_id, token_digest, fence, issued_at,"
            " expires_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, 'active')",
            (lease_id, task.task_id, request.principal, sha256_hex(token), version, now, expires),
        )
        receipt = ClaimReceipt(
            receipt_id=f"receipt-{secrets.token_hex(16)}", operation="claim", task_id=task.task_id,
            task_version=version, task_state="claimed", lease_id=lease_id, lease_token=token,
            lease_expires_at=from_micros(expires),
        )
        self._record(db, now, actor=request.principal, action="claim", outcome="claimed",
                     lineage=request.lineage_dict(), policy_version=admission.policy_version,
                     event={"kind": "claim.claimed", "task_id": task.task_id, "task_version": version,
                            "state": "claimed", "lease_id": lease_id})
        return receipt

    def _lease_operation(
        self, db: sqlite3.Connection, request: ClaimRequest, task: TaskView, now: int, admission: Admission
    ) -> ClaimReceipt:
        """Apply renew, complete, release or fail after verifying the presented lease."""
        lease = db.execute(
            "SELECT principal_id, token_digest, fence, expires_at, state FROM leases"
            " WHERE lease_id = ? AND task_id = ?",
            (request.lease_id, task.task_id),
        ).fetchone()
        if lease is None:
            raise ClaimRefused("lease.unknown")
        principal_id, token_digest, fence, expires_at, lease_state = lease
        if principal_id != request.principal:
            raise ClaimRefused("lease.principal_mismatch")
        assert request.lease_token is not None
        if not hmac.compare_digest(str(token_digest), sha256_hex(request.lease_token)):
            raise ClaimRefused("lease.token_invalid")
        if lease_state != "active":
            raise ClaimRefused("lease.not_active")
        if int(fence) != task.version or task.state != "claimed":
            raise ClaimRefused("lease.fenced")
        if now >= int(expires_at):
            raise ClaimRefused("lease.expired")
        if request.expected_task_version != task.version:
            raise ClaimRefused("task.version_conflict")
        receipt_id = f"receipt-{secrets.token_hex(16)}"
        common = {"actor": request.principal, "lineage": request.lineage_dict(),
                  "policy_version": admission.policy_version}
        if request.operation == "renew":
            expires = now + self._ttl
            _exactly_one(db.execute(
                "UPDATE leases SET expires_at = ? WHERE lease_id = ? AND state = 'active'",
                (expires, request.lease_id),
            ))
            self._record(db, now, action="renew", outcome="renewed", event=None, **common)
            return ClaimReceipt(receipt_id=receipt_id, operation="renew", task_id=task.task_id,
                                task_version=task.version, task_state="claimed",
                                lease_id=request.lease_id, lease_expires_at=from_micros(expires))
        lease_state_after, task_state_after = {
            "complete": ("completed", "completed"),
            "release": ("released", "pending"),
            "fail": ("failed", "failed"),
        }[request.operation]
        version = task.version + 1
        _exactly_one(db.execute(
            "UPDATE leases SET state = ?, ended_at = ? WHERE lease_id = ? AND state = 'active'",
            (lease_state_after, now, request.lease_id),
        ))
        _exactly_one(db.execute(
            "UPDATE tasks SET state = ?, version = ?, updated_at = ?, result_digest = ?, failure_class = ?"
            " WHERE task_id = ? AND version = ? AND state = 'claimed'",
            (task_state_after, version, now, request.result_digest, request.failure_class,
             task.task_id, task.version),
        ))
        self._record(db, now, action=request.operation, outcome=lease_state_after,
                     event={"kind": f"claim.{lease_state_after}", "task_id": task.task_id,
                            "task_version": version, "state": task_state_after,
                            "lease_id": request.lease_id, "failure_class": request.failure_class},
                     **common)
        return ClaimReceipt(receipt_id=receipt_id, operation=request.operation, task_id=task.task_id,
                            task_version=version, task_state=task_state_after, lease_id=request.lease_id,
                            result_digest=request.result_digest, failure_class=request.failure_class)

    # --- maintenance ownership and recovery (controller-only, IC-18) -----------------------

    def acquire_maintenance(self, owner_id: str, *, ttl: timedelta) -> int:
        """Become the one expiry owner for this database; return the new owner epoch.

        Refused ``worker.owner_conflict`` while another owner's row is live. A row whose
        expiry has passed (a crashed or stopped owner) is taken over with a higher epoch, which
        fences the previous owner's later sweeps.
        """
        validate_opaque_id(owner_id, "owner_id")
        ttl_us = _bounded_ttl(ttl)
        with self._tx() as db:
            now = self._now(db)
            row = db.execute(
                "SELECT owner_id, epoch, expires_at FROM maintenance_owner WHERE scope = 'expiry'"
            ).fetchone()
            if row is not None and now < int(row[2]) and row[0] != owner_id:
                conflict = True
            else:
                conflict = False
                epoch = 1 if row is None else int(row[1]) + 1
                db.execute(
                    "INSERT INTO maintenance_owner (scope, owner_id, epoch, expires_at)"
                    " VALUES ('expiry', ?, ?, ?) ON CONFLICT (scope) DO UPDATE SET"
                    " owner_id = excluded.owner_id, epoch = excluded.epoch, expires_at = excluded.expires_at",
                    (owner_id, epoch, now + ttl_us),
                )
        if conflict:
            raise ClaimRefused("worker.owner_conflict")
        return epoch

    def release_maintenance(self, owner_id: str, epoch: int) -> bool:
        """Give up ownership if ``owner_id`` at ``epoch`` still holds it; return whether it did.

        The row is kept with an expired deadline so the epoch stays monotonic.
        """
        with self._tx() as db:
            now = self._now(db)
            cursor = db.execute(
                "UPDATE maintenance_owner SET expires_at = ?"
                " WHERE scope = 'expiry' AND owner_id = ? AND epoch = ? AND expires_at > ?",
                (now, owner_id, epoch, now),
            )
            return cursor.rowcount == 1

    def recover_expired(
        self, owner_id: str, epoch: int, *, limit: int, owner_ttl: timedelta
    ) -> tuple[RecoveryReceipt, ...]:
        """Expire at most ``limit`` leases whose controller-clock expiry has passed.

        One transaction verifies that ``owner_id`` at ``epoch`` is the live maintenance owner
        (else ``worker.fenced``), extends that ownership, and for each candidate re-verifies
        with compare-and-set updates that the lease is still active and expired and that the
        task is still claimed at the lease's fence version. Rows that fail that check are left
        untouched. A ``pure`` task returns to ``pending``; an ``external`` task moves to
        ``reconcile`` because expiry cannot prove its effects did not happen (IC-16).
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_SWEEP_LIMIT:
            raise ValueError(f"limit must be an integer from 1 to {MAX_SWEEP_LIMIT}")
        ttl_us = _bounded_ttl(owner_ttl)
        fenced = False
        receipts: list[RecoveryReceipt] = []
        with self._tx() as db:
            now = self._now(db)
            owned = db.execute(
                "UPDATE maintenance_owner SET expires_at = ?"
                " WHERE scope = 'expiry' AND owner_id = ? AND epoch = ? AND expires_at > ?",
                (now + ttl_us, owner_id, epoch, now),
            )
            if owned.rowcount != 1:
                fenced = True
            else:
                candidates = db.execute(
                    "SELECT l.lease_id, l.task_id, l.fence, t.effect_class FROM leases AS l"
                    " JOIN tasks AS t ON t.task_id = l.task_id"
                    " WHERE l.state = 'active' AND l.expires_at <= ?"
                    " AND t.state = 'claimed' AND t.version = l.fence"
                    " ORDER BY l.expires_at, l.lease_id LIMIT ?",
                    (now, limit),
                ).fetchall()
                for lease_id, task_id, fence, effect_class in candidates:
                    receipt = self._expire_one(db, now, str(lease_id), str(task_id), int(fence), str(effect_class))
                    if receipt is not None:
                        receipts.append(receipt)
        if fenced:
            raise ClaimRefused("worker.fenced")
        return tuple(receipts)

    def _expire_one(
        self, db: sqlite3.Connection, now: int, lease_id: str, task_id: str, fence: int, effect_class: str
    ) -> RecoveryReceipt | None:
        """Expire one lease with compare-and-set checks; return ``None`` if anything moved."""
        disposition = "pending" if effect_class == "pure" else "reconcile"
        db.execute("SAVEPOINT expire_one")
        lease = db.execute(
            "UPDATE leases SET state = 'expired', ended_at = ?"
            " WHERE lease_id = ? AND task_id = ? AND fence = ? AND state = 'active' AND expires_at <= ?",
            (now, lease_id, task_id, fence, now),
        )
        task = db.execute(
            "UPDATE tasks SET state = ?, version = ?, updated_at = ?"
            " WHERE task_id = ? AND version = ? AND state = 'claimed'",
            (disposition, fence + 1, now, task_id, fence),
        )
        if lease.rowcount != 1 or task.rowcount != 1:
            db.execute("ROLLBACK TO expire_one")
            db.execute("RELEASE expire_one")
            return None
        db.execute("RELEASE expire_one")
        self._record(db, now, actor="controller-recovery", action="recover-expired", outcome="expired",
                     lineage=None, policy_version=POLICY_VERSION,
                     event={"kind": "claim.expired", "task_id": task_id, "task_version": fence + 1,
                            "state": disposition, "lease_id": lease_id, "disposition": disposition})
        return RecoveryReceipt(task_id=task_id, lease_id=lease_id, task_version=fence + 1,
                               disposition=disposition, recovered_at=from_micros(now))

    # --- audit and outbox -----------------------------------------------------------------

    def _record(
        self,
        db: sqlite3.Connection,
        now: int,
        *,
        actor: str,
        action: str,
        outcome: str,
        lineage: dict[str, str | bool] | None,
        policy_version: str,
        event: dict[str, Any] | None,
        event_id: str | None = None,
    ) -> None:
        """Write the audit row and, when ``event`` is given, its redacted outbox row."""
        event_id = event_id or f"event-{secrets.token_hex(16)}"
        db.execute(
            "INSERT INTO audit (event_id, actor, action, outcome, lineage, policy_version, occurred_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (event_id, actor, action, outcome, None if lineage is None else canonical_json(lineage),
             policy_version, now),
        )
        if event is None:
            return
        fields = dict(event, event_id=event_id, occurred_at=now, lineage=lineage)
        payload, payload_digest = build_redacted_payload(fields)
        db.execute(
            "INSERT INTO outbox (event_id, kind, redacted_payload, payload_digest, allowlist_digest,"
            " created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (event_id, str(event["kind"]), payload, payload_digest, ALLOWLIST_DIGEST, now),
        )

    def pending_outbox(self, limit: int) -> tuple[OutboxEvent, ...]:
        """Return up to ``limit`` unpublished events in sequence order, integrity-checked."""
        with self._lock:
            rows = self._db.execute(
                "SELECT event_id, sequence, kind, redacted_payload, payload_digest, allowlist_digest"
                " FROM outbox WHERE published_at IS NULL ORDER BY sequence LIMIT ?",
                (limit,),
            ).fetchall()
        return tuple(OutboxEvent.from_row(str(r[0]), int(r[1]), str(r[2]), str(r[3]), str(r[4]), str(r[5]))
                     for r in rows)

    def record_delivery_attempt(self, event_id: str) -> None:
        """Count one delivery attempt for ``event_id``; this touches only the outbox row."""
        with self._tx() as db:
            db.execute(
                "UPDATE outbox SET delivery_attempts = delivery_attempts + 1"
                " WHERE event_id = ? AND published_at IS NULL",
                (event_id,),
            )

    def mark_published(self, event_id: str) -> bool:
        """Mark ``event_id`` delivered once; return whether this call marked it.

        Re-marking, out-of-order marks and unknown ids are harmless: only
        ``outbox.published_at`` can change, never claim state (IC-5).
        """
        with self._tx() as db:
            now = self._now(db)
            cursor = db.execute(
                "UPDATE outbox SET published_at = ? WHERE event_id = ? AND published_at IS NULL",
                (now, event_id),
            )
            return cursor.rowcount == 1

    def record_refusal(
        self, operation: str, principal_hint: str | None, code: str, *, transport_verified: bool = True
    ) -> None:
        """Audit a refused request without proof material (IC-25).

        ``principal_hint`` is stored only when it is a valid opaque identifier; otherwise the
        actor is recorded as ``unknown``. So is an ``operation`` that is not an identifier of
        at most 64 characters. When the record cannot be written, for example because the
        write lock is held, the disk is full or the store is closed, it is
        spooled durably next to the store and enters ``audit`` in a later write transaction
        (each takes at most ``SPOOL_DRAIN_LIMIT`` files), so the refusal keeps its own code and
        its audit row is never dropped. If the record can be neither written nor spooled, the
        caller gets ``controller.busy`` instead of an unaudited refusal. That includes a record
        the drain would not accept, such as one stamped by an unusable clock, and any record
        while the spool is full.

        With ``transport_verified`` false the caller is unknown and could repeat at will, so
        only the first such refusal is recorded (``_record_unverified``).
        """
        try:
            actor = validate_opaque_id(principal_hint, "principal")
        except ValueError:
            actor = "unknown"
        action = operation if _is_action(operation) else "unknown"
        ClaimRefused(code)  # validates the code against the closed vocabulary
        if not transport_verified:
            self._record_unverified(actor=actor, action=action, outcome=f"refused:{code}")
            return
        try:
            with self._tx() as db:
                now = self._now(db)
                self._record(db, now, actor=actor, action=action, outcome=f"refused:{code}",
                             lineage=None, policy_version=POLICY_VERSION, event=None)
        except (ClaimRefused, sqlite3.Error, ValueError):  # ValueError: an unusable clock
            self._spool_refusal(f"event-{secrets.token_hex(16)}", actor=actor, action=action,
                                outcome=f"refused:{code}")

    # --- the one record for callers without a verified transport ---------------------------

    def _record_unverified(self, *, actor: str, action: str, outcome: str) -> None:
        """Record the first unverified refusal since the last review; only count the others.

        The record goes to the spool first, under an event id that is fixed until the next
        review, and is then imported like any other. One thread per process decides at a time.
        Processes that decide at the same moment can each save the file once, but the event id
        is unique in ``audit``, so one row remains and the others move to ``rejected``. Repeats
        use their own read connection and wait for no writer. If the record cannot be saved,
        the caller gets ``controller.busy``.
        """
        with _UNVERIFIED_GATE:
            event_id = self._waiting_event_id()
            name = f"{event_id}.json"
            if self._unverified_is_recorded(event_id):
                self._unverified_suppressed = (event_id, self._repeats(event_id) + 1)
                return
            self._spool_refusal(event_id, actor=actor, action=action, outcome=outcome)
        with suppress(ClaimRefused, sqlite3.Error), self._tx(name):
            pass  # imports the record now if that is possible, otherwise a later write does

    def _repeats(self, event_id: str) -> int:
        """Return the repeats counted for ``event_id``. The caller holds ``_UNVERIFIED_GATE``."""
        counted_id, count = self._unverified_suppressed
        return count if counted_id == event_id else 0

    def _waiting_event_id(self) -> str:
        """Return the current shared event id. The caller holds ``_UNVERIFIED_GATE``."""
        try:
            return self._unverified_event_id(self._reader)
        except sqlite3.Error as error:  # also a store that is closed
            raise ClaimRefused("controller.busy") from error

    def _unverified_is_recorded(self, event_id: str) -> bool:
        """Return whether the spool or ``audit`` holds the shared record.

        The spool is read before ``audit``: an import commits before it deletes the file, so a
        record on its way from one to the other is always seen. Only a valid record in a
        private spool counts; a damaged one is moved to ``rejected``. A file that cannot be
        read just now refuses ``controller.busy``. So does a failed directory flush: the save
        that made the file may have failed there, and a repeat must not count until its name is
        durable. The caller holds ``_UNVERIFIED_GATE``.
        """
        name = f"{event_id}.json"
        unreadable: OSError | None = None
        if os.path.lexists(self._spool):
            try:
                validate_private_directory(self._spool)
                if _read_spooled_refusal(self._spool / name, self._store_id) is not None:
                    _fsync_directory(self._spool)
                    return True
                self._set_aside(name)
                if name in self._spool_stuck:
                    unreadable = PermissionError("a damaged record could not be moved")
            except FileNotFoundError:
                pass
            except OSError as error:
                unreadable = error
        if self._audited_unverified(event_id) is not None:
            return True
        if unreadable is not None:
            raise ClaimRefused("controller.busy") from unreadable
        return False

    def _audited_unverified(self, event_id: str) -> tuple[Any, ...] | None:
        """Return the shared record's ``audit`` row. The caller holds ``_UNVERIFIED_GATE``."""
        try:
            return self._reader.execute(
                "SELECT event_id, actor, action, outcome, occurred_at FROM audit WHERE event_id = ?",
                (event_id,)).fetchone()
        except sqlite3.Error as error:
            raise ClaimRefused("controller.busy") from error

    def _unverified_event_id(self, db: sqlite3.Connection) -> str:
        """Return the event id that all unverified refusals share until the next review.

        It is a shared record in ``audit`` that has no review row, or else the next unused id.
        Only a store restored from a backup can hold several without a review; the newest
        comes first. This follows from ``audit`` alone, so the order of imports cannot hide a
        record or undo a review. Both answers come from one statement, so from one state of the
        database: a record that another process imports in between cannot be stepped over.
        """
        prefix = _shared_prefix(self._store_id)
        waiting, last = db.execute(
            "SELECT (SELECT event_id FROM audit AS record"
            " WHERE event_id BETWEEN :first AND :final AND NOT EXISTS"
            " (SELECT 1 FROM audit WHERE event_id = :reviewed || substr(record.event_id, -16))"
            " ORDER BY event_id DESC LIMIT 1),"
            " (SELECT MAX(event_id) FROM audit WHERE event_id BETWEEN :first AND :final)",
            {"first": prefix + "0" * 16, "final": prefix + "f" * 16,
             "reviewed": _shared_prefix(self._store_id, "reviewed")}).fetchone()
        if waiting is not None:
            return str(waiting)
        return f"{prefix}{0 if last is None else int(last[-16:], 16) + 1:016x}"

    def unverified_refusals(self) -> UnverifiedRefusals:
        """Return the record waiting for a review, if any, and how many repeats were not written.

        For the operator. The record always comes from ``audit``, where it can no longer change:
        one that is still in the spool is imported first, or ``controller.busy`` is refused.
        """
        with _UNVERIFIED_GATE:
            event_id = self._waiting_event_id()
            count = self._repeats(event_id)
            row = self._audited_unverified(event_id)
            pending = row is None and self._unverified_is_recorded(event_id)
        if pending:
            with self._tx(f"{event_id}.json"):
                pass
            with _UNVERIFIED_GATE:
                row = self._audited_unverified(event_id)
            if row is None:
                raise ClaimRefused("controller.busy")
        if row is None:
            return UnverifiedRefusals(None, None, None, None, None, count)
        return UnverifiedRefusals(*row[:4], from_micros(row[4]), count)

    def review_unverified_refusals(self, reviewer_id: str, event_id: str) -> bool:
        """Record that an operator reviewed ``event_id`` and allow one new record.

        Returns ``False``, recording no review, unless ``event_id`` is the shared record that is
        in ``audit`` now, so an operator approves exactly what ``unverified_refusals`` showed.
        The review is itself audited, with the reviewed event id in its outcome. Its own event
        id has the same number, which marks the record as reviewed and is unique in ``audit``.
        """
        reviewer = validate_opaque_id(reviewer_id, "reviewer")
        with _UNVERIFIED_GATE:
            if event_id != self._waiting_event_id() or self._audited_unverified(event_id) is None:
                return False
        with self._tx() as db:
            if self._unverified_event_id(db) != event_id:
                return False  # another process reviewed it since the check above
            self._record(db, self._now(db), actor=reviewer, action="review",
                         outcome=f"reviewed:{event_id}", lineage=None,
                         policy_version=POLICY_VERSION, event=None,
                         event_id=_shared_prefix(self._store_id, "reviewed") + event_id[-16:])
        return True

    # --- IC-25 refusal audit spool ---------------------------------------------------------

    def _spool_refusal(self, event_id: str, *, actor: str, action: str, outcome: str) -> None:
        """Durably park one refusal audit record; refuse ``controller.busy`` if that fails.

        The temporary file has a random name, so one left by a crash never blocks a later save
        under the same event id. Its record holds the event id it must be renamed to. If the save
        fails without a crash the file is removed, so retries cannot fill the spool. Only the
        shared unverified record stays when its folder cannot be flushed: retries reuse its name.
        """
        try:
            occurred = to_micros(self._clock())
        except ValueError as error:
            raise ClaimRefused("controller.busy") from error
        record = {"store_id": self._store_id, "event_id": event_id, "actor": actor,
                  "action": action, "outcome": outcome,
                  "policy_version": POLICY_VERSION, "occurred_at": occurred}
        data = canonical_json(record).encode("utf-8")
        if len(data) > _SPOOL_MAX_BYTES or _spooled_row(record, self._store_id) is None:
            raise ClaimRefused("controller.busy")  # never park a record that cannot be imported
        try:
            self._ensure_spool_directory()
            if self._spool_is_full():
                raise ClaimRefused("controller.busy")  # an audit record is never dropped for room
            temporary = self._spool / f".event-{secrets.token_hex(16)}.tmp"  # never blocked by a leftover
            flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_BINARY", 0))
            descriptor = os.open(temporary, flags, 0o600)
            try:
                try:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(descriptor, view):]
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                safe_replace(temporary, self._spool / f"{event_id}.json", durable=True)
            except OSError:
                with suppress(OSError):
                    temporary.unlink()  # the caller gets controller.busy, not the refusal
                raise
            try:
                _fsync_directory(self._spool)
            except OSError:
                if not event_id.startswith(_shared_prefix(self._store_id)):
                    with suppress(OSError):
                        (self._spool / f"{event_id}.json").unlink()
                raise
        except OSError as error:
            raise ClaimRefused("controller.busy") from error

    def _ensure_spool_directory(self) -> None:
        """Create the private spool directory once; refuse one that is not private."""
        _ensure_private_directory(self._spool)

    def _spool_is_full(self) -> bool:
        """Return whether the spool and ``rejected`` together hold ``SPOOL_MAX_ENTRIES`` entries.

        Every entry counts, except the ``rejected`` folder itself. The limit is approximate:
        writers that check at the same moment can each still add one record. A ``rejected``
        folder that is linked or not private raises ``OSError`` and is not listed.
        """
        folder = self._spool / _SPOOL_REJECTED
        if os.path.lexists(folder):
            validate_private_directory(folder)
        held = _list_names(self._spool, lambda name: name != _SPOOL_REJECTED)
        rejected = _list_names(folder, lambda name: True)
        return len(held) + len(rejected) >= SPOOL_MAX_ENTRIES

    def _drain_refusal_spool(self, db: sqlite3.Connection, names: list[str]) -> list[Path]:
        """Insert the records of the chosen spool files ``names`` into ``audit``.

        Returns the files to delete after the commit. A bad or foreign file is set aside;
        so is one that differs from the audited record with its event id. One that cannot be
        read just now stays for a later transaction. A filesystem error
        never fails or blocks the caller's transaction.
        """
        owner = db.execute("SELECT value FROM controller_meta WHERE key = 'store_id'").fetchone()
        if owner is None:
            return []  # a store without an identity yet cannot own any spooled record
        drained = []
        for name in names:
            self._spool_deferred.pop(name, None)  # only now, so a failed BEGIN keeps the order
            path = self._spool / name
            try:
                row = _read_spooled_refusal(path, str(owner[0]))
            except FileNotFoundError:
                continue  # already consumed by another process
            except OSError:
                self._spool_deferred[name] = None
                continue
            if row is None:
                self._set_aside(name)
                continue
            inserted = db.execute(
                "INSERT OR IGNORE INTO audit (event_id, actor, action, outcome, lineage,"
                " policy_version, occurred_at) VALUES (?, ?, ?, ?, NULL, ?, ?)",
                row,
            ).rowcount
            if not inserted and row != db.execute(
                    "SELECT event_id, actor, action, outcome, policy_version, occurred_at"
                    " FROM audit WHERE event_id = ?", (row[0],)).fetchone():
                self._set_aside(name)  # another record holds this id; never drop this one silently
                continue
            drained.append(path)
        return drained

    def _next_spool_names(self, first: str | None = None) -> list[str]:
        """Choose at most ``SPOOL_DRAIN_LIMIT`` files without sorting or reading the backlog.

        Runs before ``BEGIN``. Files not yet tried come first; spare room retries the oldest
        unreadable ones, so those can never keep later records out. An absent, unlistable or
        non-private spool yields nothing and never fails the caller.
        """
        names: list[str] = []
        try:
            if not stat.S_ISDIR(os.lstat(self._spool).st_mode):
                return names
            if first is not None and os.path.lexists(self._spool / first):
                names.append(first)
            with os.scandir(self._spool) as entries:
                for entry in entries:
                    name = entry.name
                    if (_is_spool_record(name) and name != first and name not in self._spool_deferred
                            and name not in self._spool_stuck):
                        names.append(name)
                        if len(names) >= SPOOL_DRAIN_LIMIT:
                            break
        except OSError:
            return []
        deferred = (name for name in self._spool_deferred if name != first)
        names.extend(itertools.islice(deferred, SPOOL_DRAIN_LIMIT - len(names)))
        if names:
            try:
                validate_private_directory(self._spool)
            except OSError:
                return []  # nothing in an unsafe spool is read, moved or deleted
        return names

    def _set_aside(self, name: str) -> None:
        """Move a bad or foreign spool file into ``rejected`` under a new, unused name.

        The random suffix means an earlier file is never overwritten. A file that cannot be
        moved stays where it is and is skipped by this instance.
        """
        folder = self._spool / _SPOOL_REJECTED
        try:
            _ensure_private_directory(folder)
            os.rename(self._spool / name, folder / f"{name}.{secrets.token_hex(8)}")
            with suppress(OSError):  # moved already; ``drain_refusal_spool`` flushes again
                _fsync_directory(folder)  # the new name first, so a crash cannot lose both
                _fsync_directory(self._spool)
        except FileNotFoundError:
            pass  # already moved by another process
        except OSError:
            self._spool_stuck.add(name)

    def drain_refusal_spool(self, *, max_rounds: int = SPOOL_DRAIN_ROUNDS) -> SpoolReport:
        """Drain in repeated bounded transactions until no importable record is left.

        For the operator, with other writers stopped. Every file is tried again, including
        ones this instance had skipped. Stops after ``max_rounds`` transactions at the
        latest. A spool that cannot be listed or flushed raises ``OSError``, and a spool or ``rejected``
        folder that is not private raises ``PermissionError``, rather than returning a report.
        A held write lock raises ``controller.busy``.
        """
        if isinstance(max_rounds, bool) or not isinstance(max_rounds, int) or max_rounds < 1:
            raise ValueError("max_rounds must be a positive integer")
        with self._lock:
            self._spool_deferred.clear()
            self._spool_stuck.clear()
        for _ in range(max_rounds):
            for folder in (self._spool, self._spool / _SPOOL_REJECTED):
                with suppress(FileNotFoundError):  # an absent folder is simply empty
                    validate_private_directory(folder)
            before = _list_names(self._spool, _is_spool_record)
            if not before:
                break
            with self._tx():
                pass  # opening the transaction drains one bounded batch
            after = _list_names(self._spool, _is_spool_record)
            with self._lock:
                untried = set(after) - set(self._spool_deferred) - self._spool_stuck
            if len(after) >= len(before) and not untried:
                break
        for folder in (self._spool / _SPOOL_REJECTED, self._spool):
            with suppress(FileNotFoundError):
                _fsync_directory(folder)  # files moved aside, also by earlier writes, are durable
        return SpoolReport(
            remaining=len(_list_names(self._spool, _is_spool_record)),
            rejected=len(_list_names(self._spool / _SPOOL_REJECTED, lambda name: True)),
            other=len(_list_names(
                self._spool, lambda name: name != _SPOOL_REJECTED and not _is_spool_record(name))),
        )


def _ensure_private_directory(path: Path) -> None:
    """Create a private directory once; refuse links, other owners and widened access.

    The parent is flushed every time: an earlier call may have made the folder and then failed.
    """
    prepare_private_directory(path)
    _fsync_directory(path.parent)


def _is_retryable(error: sqlite3.OperationalError) -> bool:
    """Return whether SQLite wrote nothing because of a lock or a full disk."""
    return any(word in str(error) for word in ("locked", "busy", "disk is full"))


def _shared_prefix(store_id: str, kind: str = "unverified") -> str:
    """Return what the ids of this store's shared records (or, for ``reviewed``, reviews) start with.

    A 16-digit hexadecimal number follows. It counts up by one per record, and a review has the
    number of the record it reviewed. All other event ids are 128 random bits; one that looks
    like these is as unlikely as guessing 64 bits.
    """
    return f"event-{sha256_hex(f'{kind}:{store_id}')[:16]}"


def _is_action(value: object) -> bool:
    """Return whether an operation name may be stored as an audit action."""
    return isinstance(value, str) and len(value) <= _MAX_ACTION_CHARS and value.isidentifier()


def _is_spool_record(name: str) -> bool:
    """Return whether a file name is one the drain reads."""
    return name.startswith("event-") and name.endswith(".json")


def _list_names(directory: Path, wanted: Callable[[str], bool]) -> list[str]:
    """Return the wanted names in ``directory``: none if absent, ``OSError`` if unlistable."""
    try:
        with os.scandir(directory) as entries:
            return [entry.name for entry in entries if wanted(entry.name)]
    except FileNotFoundError:
        return []


def _fsync_directory(path: Path) -> None:
    """Flush a directory entry on POSIX; Windows has no directory handle to flush."""
    if os.name != "posix":
        return
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_spooled_refusal(path: Path, store_id: str) -> tuple[str, str, str, str, str, int] | None:
    """Return a spooled refusal as an audit row, or ``None`` if malformed or another store's.

    Never raises for file content: ``None`` means the file is bad and is set aside for review.
    ``OSError`` means it could not be read just now (or is gone) and says nothing about the
    content.
    """
    status = os.lstat(path)
    try:
        if not stat.S_ISREG(status.st_mode) or status.st_size > _SPOOL_READ_MAX_BYTES:
            return None
        with path.open("rb") as handle:
            data = handle.read(_SPOOL_READ_MAX_BYTES + 1)  # bound the read even if the file grew
        if len(data) > _SPOOL_READ_MAX_BYTES:
            return None
        record = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        # RecursionError is not a ValueError: deeply nested JSON must not block writes
        return None
    row = _spooled_row(record, store_id)
    if row is None or path.name != f"{row[0]}.json":
        return None
    return row


def _spooled_row(record: object, store_id: str) -> tuple[str, str, str, str, str, int] | None:
    """Return a decoded spool record as an audit row, or ``None`` if ``store_id`` may not import it.

    The writer and the reader both apply this rule. ``occurred_at`` is capped at SQLite's
    signed 64-bit maximum so the later insert cannot overflow.
    """
    if not isinstance(record, dict) or set(record) != _SPOOL_KEYS:
        return None
    if record["store_id"] != store_id:
        return None
    event_id, actor, action = record["event_id"], record["actor"], record["action"]
    outcome, policy, occurred = record["outcome"], record["policy_version"], record["occurred_at"]
    if not isinstance(event_id, str) or _SPOOL_EVENT_ID.fullmatch(event_id) is None:
        return None
    if actor != "unknown":
        try:
            validate_opaque_id(actor, "principal")
        except ValueError:
            return None
    # No length rule here: earlier code spooled longer names, which are still valid records.
    if not isinstance(action, str) or not action.isidentifier():
        return None
    if not isinstance(outcome, str) or not outcome.startswith("refused:"):
        return None
    if outcome.removeprefix("refused:") not in REFUSAL_STATUS or policy != POLICY_VERSION:
        return None
    if isinstance(occurred, bool) or not isinstance(occurred, int) or not 0 <= occurred <= _SQLITE_INT_MAX:
        return None
    return event_id, actor, action, outcome, policy, occurred


_TASK_SELECT = (
    "SELECT task_id, state, version, source_ref, expected_base_sha, payload_digest, effect_class,"
    " result_digest, failure_class FROM tasks WHERE task_id = ?"
)


def _bounded_ttl(ttl: timedelta) -> int:
    """Return ``ttl`` in microseconds when it lies between one second and one day."""
    if not isinstance(ttl, timedelta) or not MIN_LEASE_TTL <= ttl <= MAX_LEASE_TTL:
        raise ValueError("ttl must be between one second and one day")
    return ttl // _MICRO


def _exactly_one(cursor: sqlite3.Cursor) -> None:
    """Assert a compare-and-set update changed exactly one row; otherwise abort the transaction."""
    if cursor.rowcount != 1:
        raise RuntimeError("compare-and-set update did not match exactly one row")


__all__ = [
    "Admission",
    "ClaimReceipt",
    "ControllerStore",
    "MAX_SWEEP_LIMIT",
    "POLICY_VERSION",
    "RecoveryReceipt",
    "SPOOL_DRAIN_LIMIT",
    "SpoolReport",
    "TaskView",
    "UnverifiedRefusals",
    "from_micros",
    "to_micros",
]
