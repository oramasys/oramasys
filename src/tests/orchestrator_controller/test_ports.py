"""C3a: Telos/Phylax ports, admission order and fail-closed deny paths (IC-3..IC-6, IC-10, IC-24, IC-25)."""
from __future__ import annotations

import dataclasses
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import threading
from contextlib import closing, contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from orama.graph import private_store
from orama.graph.private_store import prepare_private_directory, validate_private_directory
from orama.orchestrator_controller import store as store_module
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
from orama.orchestrator_controller.store import POLICY_VERSION, ControllerStore, UnverifiedRefusals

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


# --- one audit record for callers without a verified transport ----------------------------------


def _unverified(service: ControllerService, count: int) -> None:
    """Send ``count`` requests without a transport, each naming another principal and operation."""
    for number in range(count):
        operation = "claim" if number % 2 else "release"
        body = raw() if operation == "claim" else dict(raw(), operation=operation)
        refusal = _refused(service, dict(body, principal=f"agent-{number}"), transport=None)
        assert refusal.status in (400, 401)


def _review(store: ControllerStore, event_id: str | None) -> bool:
    """Review ``event_id`` with the digest of the record that ``store`` shows now."""
    return store.review_unverified_refusals("operator-1", event_id, store.unverified_refusals().digest)


def _collect_code(service: ControllerService, codes: list[str]) -> None:
    """Send one request without a transport from a thread and keep its refusal code.

    An assertion that fails in a thread does not fail the test, so the main thread must compare
    ``codes`` with what it expects. A thread that raised or did not finish leaves no code.
    """
    codes.append(_refused(service, raw(), transport=None).code)


def test_ic25_unverified_callers_get_one_audit_record_until_it_is_reviewed(tmp_path, clock, grants) -> None:
    """Repeats write nothing, also in a second instance and after a reopen; a review allows one more."""
    store = open_store(tmp_path, clock=clock)
    declare(store)
    start = len(store._read_all("audit"))
    _unverified(_service(store, clock, grants), 5)
    assert len(store._read_all("audit")) == start + 1
    waiting = store.unverified_refusals()
    assert (waiting.actor, waiting.action, waiting.suppressed) == ("agent-0", "release", 4)
    store.close()
    reopened = open_store(tmp_path, clock=clock)
    before = table_snapshot(reopened, *ALL_TABLES)
    _unverified(_service(reopened, clock, grants), 3)
    assert table_snapshot(reopened, *ALL_TABLES) == before
    assert _review(reopened, "event-" + "0" * 32) is False
    assert _review(reopened, waiting.event_id) is True
    assert _audit_outcomes(reopened)[-1] == ("operator-1", "review", f"reviewed:{waiting.event_id}")
    after = reopened.unverified_refusals()
    assert (after.event_id, after.suppressed) == (None, 0)
    assert _review(reopened, waiting.event_id) is False
    _unverified(_service(reopened, clock, grants), 3)
    assert len(reopened._read_all("audit")) == start + 3
    reopened.close()


def test_ic25_malformed_and_unverified_requests_share_the_one_record(store, clock, grants) -> None:
    """A malformed body is refused before the transport check, so it uses the same allowance."""
    start = len(store._read_all("audit"))
    service = _service(store, clock, grants)
    assert _refused(service, {"operation": "claim"}).code == "envelope.invalid"
    assert _refused(service, raw(), transport=None).code == "transport.unverified"
    assert [row[2] for row in _audit_outcomes(store)[start:]] == ["refused:envelope.invalid"]


def test_ic25_a_used_allowance_never_hides_a_verified_callers_refusal(store, clock) -> None:
    """Refusals after the transport check are audited every time."""
    service = _service(store, clock, GrantTableVerifier())
    _unverified(service, 2)
    start = len(store._read_all("audit"))
    for _ in range(3):
        assert _refused(service, raw()).code == "capability.invalid"
    assert len(store._read_all("audit")) == start + 3


def _count_saves(store: ControllerStore, monkeypatch) -> list[str]:
    """Record every attempt to write a spool file."""
    saves: list[str] = []
    real = store._spool_refusal
    monkeypatch.setattr(store, "_spool_refusal",
                        lambda event_id, **fields: (saves.append(event_id), real(event_id, **fields))[1])
    return saves


def test_ic25_concurrent_unverified_callers_save_one_file_under_write_contention(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """With the write lock held, one overlapping request writes and no repeat waits for the lock."""
    store = _contended_store(tmp_path, clock)
    start = len(store._read_all("audit"))
    service = _service(store, clock, grants)
    saves = _count_saves(store, monkeypatch)
    statements: list[str] = []
    store._db.set_trace_callback(statements.append)
    ready = threading.Barrier(8)
    codes: list[str] = []

    def call() -> None:
        """Submit once all threads are ready."""
        ready.wait(timeout=10)
        _collect_code(service, codes)

    with _hold_write_lock(tmp_path):
        threads = [threading.Thread(target=call) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert codes == ["transport.unverified"] * 8
        assert len(saves) == 1 and len(list(store._spool.iterdir())) == 1
        assert len([text for text in statements if text.startswith("BEGIN")]) == 1
        with pytest.raises(ClaimRefused, match="controller.busy"):
            store.unverified_refusals()  # it is only in the spool, where it could still change
    store._db.set_trace_callback(None)
    waiting = store.unverified_refusals()
    assert (waiting.event_id, waiting.suppressed) == (saves[0], 7)
    assert _review(store, saves[0]) is True
    assert [row[2] for row in _audit_outcomes(store)[start:]] == [
        "refused:transport.unverified", f"reviewed:{saves[0]}"]
    store.close()


def test_ic25_a_record_on_its_way_from_the_spool_to_audit_is_still_seen(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """Another instance may import and delete the file between the two lookups."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    with _hold_write_lock(tmp_path):
        _unverified(service, 1)
    saves = _count_saves(store, monkeypatch)
    others: list[ControllerStore] = []
    real = store_module._read_spooled_refusal

    def import_first(path, store_id):
        """Let a second instance import the record just before this one reads the file."""
        monkeypatch.setattr(store_module, "_read_spooled_refusal", real)
        others.append(ControllerStore(tmp_path / "state" / "c.db", clock=clock))
        return real(path, store_id)

    monkeypatch.setattr(store_module, "_read_spooled_refusal", import_first)
    _unverified(service, 1)
    assert saves == [] and store.unverified_refusals().event_id is not None
    (other,) = others
    other.close()
    store.close()


def test_ic25_two_instances_in_one_process_save_one_file(tmp_path, clock, grants, monkeypatch) -> None:
    """The guard covers the process, not one store instance."""
    first = _contended_store(tmp_path, clock)
    second = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    saves = [_count_saves(store, monkeypatch) for store in (first, second)]
    ready = threading.Barrier(8)
    codes: list[str] = []

    def call(service) -> None:
        """Submit once all threads are ready."""
        ready.wait(timeout=10)
        _collect_code(service, codes)

    services = [_service(store, clock, grants) for store in (first, second)]
    with _hold_write_lock(tmp_path):
        threads = [threading.Thread(target=call, args=(services[i % 2],)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert codes == ["transport.unverified"] * 8
        assert len(saves[0] + saves[1]) == 1 and len(_spool_files(tmp_path)) == 1
    second.close()
    first.close()


@pytest.mark.parametrize("imported_first", [False, True])
def test_ic25_a_late_process_neither_replaces_nor_loses_a_record(
    tmp_path, clock, grants, monkeypatch, imported_first: bool,
) -> None:
    """A process that saw no record may save its own; both are audited and wait for a review."""
    store = _contended_store(tmp_path, clock)
    start = len(store._read_all("audit"))
    with _hold_write_lock(tmp_path):
        _unverified(_service(store, clock, grants), 1)
    if imported_first:
        assert store.unverified_refusals().actor == "agent-0"
    first = store._unverified_event_id(store._db)
    second = store_module._next_shared_id(first)
    with _hold_write_lock(tmp_path):
        monkeypatch.setattr(store, "_unverified_is_recorded", lambda event_id: False)
        store.record_refusal("claim", "late-writer", "transport.unverified", transport_verified=False)
        monkeypatch.undo()
        assert len(_spool_files(tmp_path)) == (1 if imported_first else 2)
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected, report.other) == (0, 0, 0)
    actors = set()
    for event_id in (second, first):
        shown = store.unverified_refusals()
        assert shown.event_id == event_id
        actors.add(shown.actor)
        assert _review(store, event_id) is True
    assert actors == {"agent-0", "late-writer"}
    assert store.unverified_refusals().event_id is None
    assert sorted(row[0] for row in _audit_outcomes(store)[start:]) == [
        "agent-0", "late-writer", "operator-1", "operator-1"]
    store.close()


@pytest.mark.parametrize("then", ["leave", "retake", "crash"])
def test_ic25_cleanup_never_deletes_another_writers_record(tmp_path, clock, monkeypatch, then) -> None:
    """After the commit another drainer may delete the file and a late writer may reuse its name.

    Whatever happens next (nothing, a third writer, the end of the process), a later drain
    imports every record, and each waits for its own review.
    """
    store = _contended_store(tmp_path, clock)
    event_id = _shared_spool_file(store, tmp_path, 0)
    path = store._spool / f"{event_id}.json"
    late = path.read_bytes().replace(b"agent-a", b"agent-z")
    real = os.rename

    def swap_then_rename(src, dst) -> None:
        """Put the other writer's file under the name just before the cleanup takes it."""
        monkeypatch.setattr(store_module.os, "rename", real)
        assert Path(src) == path
        path.write_bytes(late)
        real(src, dst)
        if then == "retake":
            path.write_bytes(late.replace(b"agent-z", b"agent-y"))
        if then == "crash":
            raise _Crash

    monkeypatch.setattr(store_module.os, "rename", swap_then_rename)
    with pytest.raises(_Crash) if then == "crash" else nullcontext(), store._tx():
        pass
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected, report.other) == (0, 0, 0)
    actors = []
    while (shown := store.unverified_refusals()).event_id is not None:
        actors.append(shown.actor)
        assert _review(store, shown.event_id)
    assert sorted(actors) == ["agent-a", *(["agent-y"] if then == "retake" else []), "agent-z"]
    store.close()


def test_ic25_a_spare_name_needs_no_longer_path_than_a_rejected_one(tmp_path, clock) -> None:
    """Windows limits a path to 260 characters unless the host allows more."""
    store = _contended_store(tmp_path, clock)
    name = f"{_shared_spool_file(store, tmp_path, 0)}.json"
    (store._spool / name).write_bytes(b"{")
    store.drain_refusal_spool()
    (rejected,) = (store._spool / "rejected").iterdir()
    assert len(str(store._spare_path(name.removesuffix(".json")))) <= len(str(rejected))
    store.close()


def test_ic25_a_look_alike_of_a_renumbered_record_is_kept(tmp_path, clock, grants) -> None:
    """A row that got number 1 later is no copy of the record that was saved with number 1."""
    store = _contended_store(tmp_path, clock)
    _unverified(_service(store, clock, grants), 1)
    for number in (0, 1, 1):  # 0 is audited as 1, then 1 as 2; the last is a copy
        _shared_spool_file(store, tmp_path, number)
        assert store.drain_refusal_spool().remaining == 0
    waiting = 0
    while (shown := store.unverified_refusals()).event_id is not None:
        waiting += 1
        assert _review(store, shown.event_id)
    assert waiting == 3
    store.close()


def test_ic25_nothing_waits_only_when_the_spool_holds_no_shared_record(tmp_path, clock) -> None:
    """A lookup first imports what a collision left, also behind a backlog, or is busy."""
    store = _contended_store(tmp_path, clock)
    path = store._spool / f"{_shared_spool_file(store, tmp_path, 0)}.json"
    spare = path.with_name(f"{path.stem}.{'0' * 16}.json")
    data = path.read_bytes()
    assert _review(store, path.stem)
    spare.write_bytes(data)  # a copy of the reviewed record: nothing waits
    assert store.unverified_refusals().event_id is None and not spare.exists()
    _spool_many(store, tmp_path, _BOUND * 2)
    spare.write_bytes(data.replace(b"agent-a", b"agent-z"))
    with closing(_hold_write_lock(tmp_path)), pytest.raises(ClaimRefused, match="controller.busy"):
        store.unverified_refusals()
    assert store.unverified_refusals().actor == "agent-z"
    store.close()


@pytest.mark.parametrize("missed", ["renamed-after", "renamed-during", "imported"])
def test_ic25_a_lookup_sees_a_record_that_another_process_moves(
        tmp_path, clock, monkeypatch, missed) -> None:
    """The listing shows the old name, or no name at all, while the record moves on."""
    store = _contended_store(tmp_path, clock)
    path = store._spool / f"{_shared_spool_file(store, tmp_path, 0)}.json"
    real = store._shared_spool_names

    def move_meanwhile() -> list[str]:
        """List once while another process takes or imports the file."""
        monkeypatch.setattr(store, "_shared_spool_names", real)
        names = real()
        if missed == "imported":
            other = ControllerStore(tmp_path / "state" / "c.db", clock=clock)
            other.close()  # opening imports the backlog
        else:
            store._take(path.name)
        return names if missed == "renamed-after" else []

    monkeypatch.setattr(store, "_shared_spool_names", move_meanwhile)
    assert store.unverified_refusals().event_id == path.stem
    store.close()


def test_ic25_a_lookup_is_busy_while_a_shared_file_cannot_be_read(tmp_path, clock, monkeypatch) -> None:
    """The lookup ends, and it does not say that nothing waits."""
    store = _contended_store(tmp_path, clock)
    event_id = _shared_spool_file(store, tmp_path, 0)

    def locked(*args) -> None:
        """Fail like a file another program holds open."""
        raise PermissionError("in use")

    with monkeypatch.context() as patch:
        patch.setattr(store_module, "_read_spooled_refusal", locked)
        with pytest.raises(ClaimRefused, match="controller.busy"):
            store.unverified_refusals()
    assert store.unverified_refusals().event_id == event_id
    store.close()


@pytest.mark.parametrize("by_request", [False, True], ids=["drain", "request"])
def test_ic25_a_valid_record_is_never_set_aside_for_a_damaged_one(
        tmp_path, clock, grants, monkeypatch, by_request) -> None:
    """A writer may reuse the name between the read of a damaged file and its move."""
    store = _contended_store(tmp_path, clock)
    path = store._spool / f"{_shared_spool_file(store, tmp_path, 0)}.json"
    valid = path.read_bytes()
    path.write_bytes(b"{")
    real = store._set_aside

    def swap(name: str, *rest) -> None:
        """Put the valid record under the name after the damaged one was read."""
        monkeypatch.setattr(store, "_set_aside", real)
        path.write_bytes(valid)
        real(name, *rest)

    monkeypatch.setattr(store, "_set_aside", swap)
    if by_request:
        _unverified(_service(store, clock, grants), 1)
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (0, 0)
    actors = []
    while (shown := store.unverified_refusals()).event_id is not None:
        actors.append(shown.actor)
        assert _review(store, shown.event_id)
    assert sorted(actors) == (["agent-0", "agent-a"] if by_request else ["agent-a"])
    store.close()


def test_ic25_two_records_that_differ_only_in_their_number_are_both_kept(tmp_path, clock, grants) -> None:
    """After a restore a copied record can look like one that is audited under another number."""
    store = _contended_store(tmp_path, clock)
    _unverified(_service(store, clock, grants), 1)
    first = store.unverified_refusals().event_id
    second = _shared_spool_file(store, tmp_path, 1)
    store.drain_refusal_spool()
    for _ in range(2):  # the second time it is the same record again
        assert _shared_spool_file(store, tmp_path, 0) == first
        assert store.drain_refusal_spool().remaining == 0
    waiting = []
    while (shown := store.unverified_refusals()).event_id is not None:
        waiting.append((shown.event_id, shown.actor))
        assert _review(store, shown.event_id)
    third = store_module._next_shared_id(second)
    assert waiting == [(third, "agent-a"), (second, "agent-a"), (first, "agent-0")]
    lineage = store._db.execute("SELECT lineage FROM audit WHERE event_id = ?", (third,)).fetchone()[0]
    assert json.loads(lineage) == {"spooled_as": first}
    store.close()


def _back_up(tmp_path) -> None:
    """Take an online backup of the test store."""
    with closing(sqlite3.connect(tmp_path / "state" / "c.db")) as source, \
            closing(sqlite3.connect(tmp_path / "backup.db")) as backup:
        source.backup(backup)


def _restore(store: ControllerStore, tmp_path, clock) -> ControllerStore:
    """Close ``store``, put the backup in its place and open it; the spool stays."""
    store.close()
    live = tmp_path / "state" / "c.db"
    for suffix in ("", "-wal", "-shm"):
        live.with_name(live.name + suffix).unlink(missing_ok=True)
    shutil.copyfile(tmp_path / "backup.db", live)
    live.chmod(0o600)  # the restore procedure requires a private file
    return ControllerStore(live, clock=clock, busy_timeout=0.05)


def test_ic25_a_newer_spool_is_reviewed_once_after_a_real_restore(tmp_path, clock, grants) -> None:
    """The backup knows neither the review nor the later record; the record waits exactly once."""
    store = _contended_store(tmp_path, clock)
    _back_up(tmp_path)
    _unverified(_service(store, clock, grants), 1)
    first = store.unverified_refusals().event_id
    assert _review(store, first)
    with closing(_hold_write_lock(tmp_path)):
        _unverified(_service(store, clock, grants), 1)
        (later,) = _spool_files(tmp_path)
        saved = later.read_bytes()
    later.unlink()
    restored = _restore(store, tmp_path, clock)
    later.write_bytes(saved)
    assert restored.drain_refusal_spool().remaining == 0
    assert restored.unverified_refusals().event_id == later.stem != first
    assert _review(restored, later.stem)
    for number in (2, 3):
        assert restored.unverified_refusals().event_id is None
        _unverified(_service(restored, clock, grants), 1)
        assert restored.unverified_refusals().event_id == f"{first[:-16]}{number:016x}"
        assert _review(restored, f"{first[:-16]}{number:016x}")
    restored.close()


def test_ic25_a_review_counts_only_for_the_record_that_was_shown(tmp_path, clock, grants) -> None:
    """After a restore a new refusal reuses the event id; the earlier review must not cover it."""
    store = _contended_store(tmp_path, clock)
    _back_up(tmp_path)
    _unverified(_service(store, clock, grants), 1)
    shown = store.unverified_refusals()
    clock.advance(0.001)  # the new refusal comes later than the one that was shown
    restored = _restore(store, tmp_path, clock)
    _unverified(_service(restored, clock, grants), 1)
    current = restored.unverified_refusals()
    assert current.event_id == shown.event_id and current.digest != shown.digest
    rows = len(restored._read_all("audit"))
    assert restored.review_unverified_refusals("operator-1", shown.event_id, shown.digest) is False
    assert restored.unverified_refusals() == current and len(restored._read_all("audit")) == rows
    assert restored.review_unverified_refusals("operator-1", current.event_id, current.digest) is True
    restored.close()


def test_ic25_a_review_of_a_renumbered_record_does_not_cover_its_look_alike(tmp_path, clock, grants) -> None:
    """After a restore the same number can belong to a record that differs only in ``lineage``."""
    store = _contended_store(tmp_path, clock)
    _unverified(_service(store, clock, grants), 1)
    _back_up(tmp_path)
    _shared_spool_file(store, tmp_path, 0)  # its number is taken, so it gets the next one
    shown = store.unverified_refusals() if store.drain_refusal_spool().remaining == 0 else None
    restored = _restore(store, tmp_path, clock)
    assert _shared_spool_file(restored, tmp_path, 1) == shown.event_id  # saved with that number
    assert restored.drain_refusal_spool().remaining == 0
    current = restored.unverified_refusals()
    assert dataclasses.replace(current, digest=shown.digest) == shown and current.digest != shown.digest
    assert restored.review_unverified_refusals("operator-1", shown.event_id, shown.digest) is False
    assert restored.review_unverified_refusals("operator-1", current.event_id, current.digest) is True
    restored.close()


def test_ic25_the_digest_covers_every_field_of_the_record(store) -> None:
    """Every column of the ``audit`` table counts, so does the store; a new column cannot be missed."""
    columns = [str(row[1]) for row in store._db.execute("PRAGMA table_info(audit)")]
    assert {"sequence", "event_id", "lineage"} <= set(columns)
    store._db.execute(
        "INSERT INTO audit (event_id, actor, action, outcome, policy_version, occurred_at)"
        " VALUES ('event-1', 'a', 'claim', 'refused:x', 'p', 1)")

    def digest(event_id: str = "event-1", store_id: str = store.store_id) -> str:
        """Digest the row as the store reads it."""
        return store_module._record_digest(store_id, store_module._audit_row(store._db, event_id))

    original = digest()
    assert digest(store_id="controller-store-other") != original
    for column in columns:
        changed = 1000 if column in ("sequence", "occurred_at") else "other"
        store._db.execute("BEGIN")
        store._db.execute(f"UPDATE audit SET {column} = ?", (changed,))
        assert digest("other" if column == "event_id" else "event-1") != original, column
        store._db.execute("ROLLBACK")
    assert digest() == original


def test_ic25_a_slow_spool_does_not_hold_up_another_store(tmp_path, clock, grants, monkeypatch) -> None:
    """Stores in one process wait for each other only when they are the same store."""
    slow, other = open_store(tmp_path, clock=clock), _contended_store(tmp_path, clock)
    same = ControllerStore(tmp_path / "state" / "c.db", clock=clock)
    assert same._gate is other._gate and slow._gate is not other._gate
    entered, release = threading.Event(), threading.Event()
    real = slow._spool_is_full

    def stall() -> bool:
        """Stand in for a volume that answers late."""
        entered.set()
        release.wait(timeout=30)
        return real()

    monkeypatch.setattr(slow, "_spool_is_full", stall)
    codes: list[str] = []
    blocked = threading.Thread(target=_collect_code, args=(_service(slow, clock, grants), []), daemon=True)
    blocked.start()
    try:
        assert entered.wait(timeout=10)
        caller = threading.Thread(target=_collect_code, args=(_service(other, clock, grants), codes), daemon=True)
        caller.start()
        caller.join(timeout=10)
        assert codes == ["transport.unverified"]
        assert other.unverified_refusals().event_id is not None
    finally:
        release.set()
    blocked.join(timeout=10)
    for store in (slow, other, same):
        store.close()


def test_ic25_a_file_that_appears_during_the_check_is_not_set_aside(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """Only a file that was read and found damaged moves to ``rejected``."""
    store = _contended_store(tmp_path, clock)
    with _hold_write_lock(tmp_path):
        _unverified(_service(store, clock, grants), 1)
        (shared,) = _spool_files(tmp_path)

        def absent(path, store_id):
            """Behave as if the other process had not saved its file yet."""
            raise FileNotFoundError(path)

        monkeypatch.setattr(store_module, "_read_spooled_refusal", absent)
        _unverified(_service(store, clock, grants), 1)
        monkeypatch.undo()
        assert shared.exists() and not (store._spool / "rejected").exists()
    store.close()


def test_ic25_a_repeat_does_not_wait_for_a_busy_store(tmp_path, clock, grants) -> None:
    """A repeat finishes while another request holds the store's own lock."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    _unverified(service, 1)
    codes: list[str] = []
    with store._lock:
        repeat = threading.Thread(target=_collect_code, args=(service, codes), daemon=True)
        repeat.start()
        repeat.join(timeout=10)
        assert not repeat.is_alive()
    assert codes == ["transport.unverified"]
    assert store.unverified_refusals().suppressed == 1
    store.close()


def test_ic25_closing_a_busy_store_does_not_hold_up_another_store(tmp_path, clock, grants) -> None:
    """``close`` waits for a running transaction without holding the gate of another store."""
    busy, other = open_store(tmp_path, clock=clock), _contended_store(tmp_path, clock)
    service = _service(other, clock, grants)
    _unverified(service, 1)
    codes: list[str] = []
    with busy._lock:
        closer = threading.Thread(target=busy.close, daemon=True)
        closer.start()
        closer.join(timeout=0.3)
        assert closer.is_alive()  # it waits for the transaction
        repeat = threading.Thread(target=_collect_code, args=(service, codes), daemon=True)
        repeat.start()
        repeat.join(timeout=10)
        assert codes == ["transport.unverified"]
    closer.join(timeout=10)
    assert not closer.is_alive()
    other.close()


def test_ic25_repeats_are_counted_for_the_record_they_repeat(tmp_path, clock, grants) -> None:
    """A review in one instance neither leaves nor loses a count in another instance."""
    first = _contended_store(tmp_path, clock)
    second = ControllerStore(tmp_path / "state" / "c.db", clock=clock)
    services = [_service(store, clock, grants) for store in (first, second)]
    _unverified(services[0], 3)
    waiting = first.unverified_refusals()
    assert waiting.suppressed == 2
    assert _review(second, waiting.event_id)
    assert first.unverified_refusals() == UnverifiedRefusals(None, None, None, None, None, None, 0)
    _unverified(services[1], 1)
    _unverified(services[0], 1)
    assert [store.unverified_refusals().suppressed for store in (first, second)] == [1, 0]
    first.close()
    second.close()


def test_ic25_a_repeat_counts_only_when_the_saved_name_is_durable(
        tmp_path, clock, grants, monkeypatch) -> None:
    """After a failed directory flush each repeat flushes again before it counts as recorded."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    flush = store_module._fsync_directory
    failing = True

    def flaky(path: Path) -> None:
        """Fail for the spool folder while ``failing`` is set."""
        if failing and path == store._spool:
            raise OSError("flush failed")
        flush(path)

    monkeypatch.setattr(store_module, "_fsync_directory", flaky)
    with _hold_write_lock(tmp_path):
        for _ in range(2):
            assert _refused(service, raw(), transport=None).code == "controller.busy"
            assert len(_spool_files(tmp_path)) == 1
        failing = False
        _unverified(service, 1)
        assert len(_spool_files(tmp_path)) == 1
    assert store.unverified_refusals().suppressed == 1
    store.close()


def test_ic25_a_new_spool_folder_is_durable_before_a_refusal_counts(
        tmp_path, clock, grants, monkeypatch) -> None:
    """A failed flush of the folder that holds the spool is tried again, not forgotten."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    flush = store_module._fsync_directory
    flushed: list[Path] = []

    def fail_once(path: Path) -> None:
        """Fail the first flush of the store folder and note the later ones."""
        if path == store._spool.parent:
            flushed.append(path)
            if len(flushed) == 1:
                raise OSError("flush failed")
        flush(path)

    monkeypatch.setattr(store_module, "_fsync_directory", fail_once)
    with _hold_write_lock(tmp_path):
        assert _refused(service, raw(), transport=None).code == "controller.busy"
        assert store._spool.is_dir() and _spool_files(tmp_path) == []
        _unverified(service, 1)
    assert len(flushed) == 2
    store.close()


@pytest.mark.parametrize("verified", [True, False])
def test_ic25_a_full_disk_keeps_the_refusal_in_the_spool(tmp_path, clock, grants, verified) -> None:
    """SQLite rolls back by itself when the disk is full; the refusal is still saved."""
    store = _contended_store(tmp_path, clock)
    before = len(store._read_all("audit"))
    pages = store._db.execute("PRAGMA page_count").fetchone()[0]
    store._db.execute(f"PRAGMA max_page_count = {pages}")
    hint = "agent-" + "a" * 100
    saved = 0
    while not _spool_files(tmp_path):
        store.record_refusal("claim", hint, "capability.invalid", transport_verified=verified)
        saved += 1
        assert saved < 1_000
        if not verified:  # one record only, so fill the free space with verified ones first
            break
    if not verified:
        waiting = store.unverified_refusals().event_id
        while not _spool_files(tmp_path):
            store.record_refusal("claim", hint, "capability.invalid")
            saved += 1
        with pytest.raises(ClaimRefused, match="controller.busy"):
            _review(store, waiting)
        assert store.unverified_refusals().event_id == waiting
    assert not store._db.in_transaction
    assert len(store._read_all("audit")) + len(_spool_files(tmp_path)) == before + saved
    store._db.execute("PRAGMA max_page_count = 1000000")
    assert store.drain_refusal_spool().remaining == 0
    assert len(store._read_all("audit")) == before + saved
    store.close()


def test_ic25_a_verified_refusal_that_cannot_be_flushed_leaves_no_file(
        tmp_path, clock, monkeypatch) -> None:
    """Retries after a failed folder flush cannot fill the spool."""
    store = _contended_store(tmp_path, clock)
    flush = store_module._fsync_directory

    def failing(path: Path) -> None:
        """Fail for the spool folder only."""
        if path == store._spool:
            raise OSError("flush failed")
        flush(path)

    monkeypatch.setattr(store_module, "_fsync_directory", failing)
    with _hold_write_lock(tmp_path):
        for _ in range(3):
            with pytest.raises(ClaimRefused, match="controller.busy"):
                store.record_refusal("claim", "agent-a", "capability.invalid")
    assert _spool_files(tmp_path) == []
    store.close()


def test_ic25_a_refusal_after_close_is_saved_or_busy(tmp_path, clock) -> None:
    """A request that ends after ``close`` gets no raw SQLite error."""
    store = _contended_store(tmp_path, clock)
    store.close()
    store.record_refusal("claim", "agent-a", "capability.invalid")
    assert len(_spool_files(tmp_path)) == 1
    with pytest.raises(ClaimRefused, match="controller.busy"):
        store.record_refusal("claim", None, "transport.unverified", transport_verified=False)


def test_ic25_an_unusable_clock_refuses_busy_without_contention(tmp_path, clock) -> None:
    """The same clock error gives the same answer with and without a held write lock."""
    store = _contended_store(tmp_path, clock)
    store._clock = lambda: datetime(2026, 1, 1)
    with pytest.raises(ClaimRefused, match="controller.busy"):
        store.record_refusal("claim", "agent-a", "capability.invalid")
    assert _spool_files(tmp_path) == []
    store.close()


def _shared_spool_file(store: ControllerStore, tmp_path, reviews: int) -> str:
    """Spool the shared record with number ``reviews``; return its event id."""
    event_id = f"{store_module._shared_prefix(store.store_id)}{reviews:016x}"
    path = _spool_record(store, tmp_path, "a", event_id=event_id)
    path.rename(path.with_name(f"{event_id}.json"))
    return event_id


@pytest.mark.parametrize("ahead", [1, 1_001, 10**12])
def test_ic25_a_recovered_record_waits_for_a_review_after_a_restore(
        tmp_path, clock, grants, ahead) -> None:
    """A record from any number of reviews after the backup waits, whichever write imports it."""
    store = _contended_store(tmp_path, clock)
    later = _shared_spool_file(store, tmp_path, ahead)
    declare(store, "task-2")
    assert store.unverified_refusals().event_id == later
    rows = len(store._read_all("audit"))
    _unverified(_service(store, clock, grants), 2)
    assert len(store._read_all("audit")) == rows  # still the one allowed record
    assert _review(store, later)
    assert store.unverified_refusals().event_id is None
    _unverified(_service(store, clock, grants), 1)
    assert store.unverified_refusals().event_id == f"{later[:-16]}{ahead + 1:016x}"
    store.close()


def test_ic25_recovered_records_wait_in_any_import_order(tmp_path, clock, grants) -> None:
    """Each record is shown until it is reviewed, and never again, whatever arrives later."""
    store = _contended_store(tmp_path, clock)
    _unverified(_service(store, clock, grants), 1)
    first = store.unverified_refusals().event_id
    late = _shared_spool_file(store, tmp_path, 5)
    store.drain_refusal_spool()
    for waiting in (late, first):
        assert store.unverified_refusals().event_id == waiting
        assert _review(store, waiting)
    early = _shared_spool_file(store, tmp_path, 3)
    store.drain_refusal_spool()
    assert store.unverified_refusals().event_id == early
    assert _review(store, early)
    assert store.unverified_refusals().event_id is None
    _unverified(_service(store, clock, grants), 1)
    assert store.unverified_refusals().event_id == f"{late[:-16]}{6:016x}"
    store.close()


def test_ic25_a_review_that_imports_another_record_leaves_it_waiting(tmp_path, clock) -> None:
    """The review's own transaction can import a record; the operator sees that one next."""
    store = _contended_store(tmp_path, clock)
    shown = _shared_spool_file(store, tmp_path, 5)
    store.drain_refusal_spool()
    assert store.unverified_refusals().event_id == shown
    newer = _shared_spool_file(store, tmp_path, 6)
    assert _review(store, shown) is False
    assert store.unverified_refusals().event_id == newer
    older = _shared_spool_file(store, tmp_path, 3)
    assert _review(store, newer) is True
    for waiting in (shown, older):
        assert store.unverified_refusals().event_id == waiting
        assert _review(store, waiting) is True
    assert store.unverified_refusals().event_id is None
    store.close()


def test_ic25_a_different_record_with_a_used_event_id_gets_its_own_number(tmp_path, clock, grants) -> None:
    """After a restore a copied record can meet a new one with its event id; both are reviewed."""
    store = _contended_store(tmp_path, clock)
    _unverified(_service(store, clock, grants), 1)
    event_id = store.unverified_refusals().event_id
    copied = _shared_spool_file(store, tmp_path, 0)
    assert copied == event_id
    content = (store._spool / f"{copied}.json").read_bytes()
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (0, 0)
    waiting = store.unverified_refusals()
    assert (waiting.event_id, waiting.actor) == (f"{event_id[:-16]}{1:016x}", "agent-a")
    assert _review(store, waiting.event_id) is True
    rows = len(store._read_all("audit"))
    (store._spool / f"{copied}.json").write_bytes(content)  # the same copy once more
    assert store.drain_refusal_spool().remaining == 0
    assert len(store._read_all("audit")) == rows
    assert store.unverified_refusals().actor == "agent-0"
    store.close()


def test_ic25_a_conflict_without_a_free_number_stays_in_the_spool(tmp_path, clock) -> None:
    """The last number cannot be counted up; the record is neither lost nor hidden."""
    store = _contended_store(tmp_path, clock)
    event_id = _shared_spool_file(store, tmp_path, 2**64 - 1)
    store.drain_refusal_spool()
    path = store._spool / f"{event_id}.json"
    _shared_spool_file(store, tmp_path, 2**64 - 1)
    path.write_bytes(path.read_bytes().replace(b"agent-a", b"agent-z"))
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (1, 0)
    assert _review(store, event_id)
    declare(store)  # normal writes go on
    with pytest.raises(ClaimRefused, match="controller.busy"):
        store.unverified_refusals()
    store.close()


@pytest.mark.parametrize("shared", [True, False])
def test_ic25_a_rollback_leaves_a_conflicting_record_in_the_spool(tmp_path, clock, shared) -> None:
    """Only a committed row may send a record to ``rejected``; a file move is not rolled back."""
    store = _contended_store(tmp_path, clock)
    event_id = (_shared_spool_file(store, tmp_path, 2**64 - 1) if shared
                else _spool_record(store, tmp_path, "a").stem)
    path = store._spool / f"{event_id}.json"
    spare = path.with_name(f"{event_id}.{'0' * 16}.json")
    spare.write_bytes(path.read_bytes().replace(b"agent-a", b"agent-z"))
    with pytest.raises(RuntimeError, match="later step"), store._tx():
        raise RuntimeError("later step")
    assert path.exists() and spare.exists() and not (store._spool / "rejected").exists()
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == ((1, 0) if shared else (0, 1))
    store.close()


def test_ic25_the_drain_reports_nothing_until_moved_files_are_durable(
        tmp_path, clock, monkeypatch) -> None:
    """A failed flush of ``rejected`` reaches the operator, and a later run succeeds."""
    store = _contended_store(tmp_path, clock)
    _spool_record(store, tmp_path, "a", store_id="controller-store-other")
    flush = store_module._fsync_directory

    def failing(path: Path) -> None:
        """Fail for the ``rejected`` folder only."""
        if path == store._spool / "rejected":
            raise OSError("flush failed")
        flush(path)

    with monkeypatch.context() as patch:
        patch.setattr(store_module, "_fsync_directory", failing)
        declare(store)  # a normal write is not held up
        with pytest.raises(OSError, match="flush failed"):
            store.drain_refusal_spool()
    assert store.drain_refusal_spool().rejected == 1
    store.close()


def test_ic25_the_waiting_record_is_imported_ahead_of_a_backlog(tmp_path, clock) -> None:
    """The operator sees the record although one import takes only part of the spool."""
    store = _contended_store(tmp_path, clock)
    with _hold_write_lock(tmp_path):
        store.record_refusal("claim", None, "transport.unverified", transport_verified=False)
    _spool_many(store, tmp_path, 100)
    assert store.unverified_refusals().outcome == "refused:transport.unverified"
    store.close()


def test_ic25_a_late_copy_of_a_reviewed_record_does_not_reopen_it(tmp_path, clock, grants) -> None:
    """The same record again changes nothing; another one with its number was never reviewed."""
    store = _contended_store(tmp_path, clock)
    with _hold_write_lock(tmp_path):
        _unverified(_service(store, clock, grants), 1)
    (path,) = _spool_files(tmp_path)
    copy = path.read_bytes()
    assert _review(store, path.stem)
    path.write_bytes(copy)
    assert store.drain_refusal_spool().remaining == 0
    assert store.unverified_refusals().event_id is None
    path.write_bytes(copy.replace(b"agent-0", b"agent-9"))
    assert store.drain_refusal_spool().remaining == 0
    assert store.unverified_refusals().actor == "agent-9"
    assert _review(store, f"{path.stem[:-16]}{1:016x}")
    assert store.unverified_refusals().event_id is None
    store.close()


def test_ic25_the_waiting_record_is_found_with_an_index(store) -> None:
    """The lookup on the request path is one statement and never reads the whole audit table."""
    statements: list[str] = []
    store._db.set_trace_callback(statements.append)
    store._unverified_event_id(store._db)
    store._db.set_trace_callback(None)
    (lookup,) = statements
    plan = [str(row[3]) for row in store._db.execute(f"EXPLAIN QUERY PLAN {lookup}")]
    assert sum("USING COVERING INDEX" in step for step in plan) == 3
    assert not [step for step in plan if "TEMP B-TREE" in step
                or step.startswith("SCAN") and step != "SCAN CONSTANT ROW"]


@pytest.mark.parametrize("reviewed", [0, 1])
def test_ic25_a_record_imported_during_the_lookup_is_not_stepped_over(
        tmp_path, clock, grants, reviewed) -> None:
    """Another process commits the shared record between two reads: still one record waits."""
    store = _contended_store(tmp_path, clock)
    for _ in range(reviewed):
        _unverified(_service(store, clock, grants), 1)
        assert _review(store, store.unverified_refusals().event_id)
    shared = store._unverified_event_id(store._db)
    other = sqlite3.connect(tmp_path / "state" / "c.db", isolation_level=None)
    seen: list[str] = []

    def commit_before_the_second_read(statement: str) -> None:
        """Import the record as another process would, just before the second statement."""
        seen.append(statement)
        if len(seen) == 2:
            other.execute(
                "INSERT INTO audit (event_id, actor, action, outcome, policy_version, occurred_at)"
                " VALUES (?, 'agent-9', 'claim', 'refused:transport.unverified', ?, 1)",
                (shared, store_module.POLICY_VERSION))

    store._reader.set_trace_callback(commit_before_the_second_read)
    _unverified(_service(store, clock, grants), 1)
    store._reader.set_trace_callback(None)
    other.close()
    prefix = store_module._shared_prefix(store.store_id)
    rows = [row[0] for row in store._db.execute("SELECT event_id FROM audit ORDER BY event_id")]
    assert [row for row in rows if row.startswith(prefix)][reviewed:] == [shared]
    waiting = store.unverified_refusals()
    assert (waiting.event_id, waiting.actor, waiting.suppressed) == (shared, "agent-9", 1)
    store.close()


def test_ic25_the_waiting_record_is_never_imported_from_an_unsafe_spool(tmp_path, clock, grants) -> None:
    """The file that is imported first gets the same folder check as every other."""
    store = _contended_store(tmp_path, clock)
    with _hold_write_lock(tmp_path):
        _unverified(_service(store, clock, grants), 1)
    (shared,) = _spool_files(tmp_path)
    spool, target = shared.parent, shared.parent.with_name("elsewhere")
    spool.rename(target)
    _link_folder(spool, target)
    start = len(store._read_all("audit"))
    assert store._next_spool_names(shared.name) == []
    with pytest.raises(ClaimRefused, match="controller.busy"):
        store.unverified_refusals()
    assert store.review_unverified_refusals("operator-1", shared.stem, "0" * 64) is False
    assert len(store._read_all("audit")) == start and (target / shared.name).exists()
    store.close()


def test_ic25_a_review_without_a_record_imports_nothing(tmp_path, clock, grants) -> None:
    """A refused review leaves the backlog where it was."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, GrantTableVerifier())
    with _hold_write_lock(tmp_path):
        _refused(service, raw())
    start = len(store._read_all("audit"))
    current = store._unverified_event_id(store._db)
    assert store.review_unverified_refusals("operator-1", current, "0" * 64) is False
    assert len(store._read_all("audit")) == start and len(_spool_files(tmp_path)) == 1
    store.close()


@pytest.mark.parametrize("content", [b"", b"{", b'{"store_id": "other"}'])
def test_ic25_a_damaged_shared_file_does_not_count_as_the_record(tmp_path, clock, grants, content) -> None:
    """The damaged file is kept in ``rejected`` and the refusal is recorded properly."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, grants)
    with _hold_write_lock(tmp_path):
        _unverified(service, 1)
        (shared,) = store._spool.iterdir()
        shared.write_bytes(content)
        with pytest.raises(ClaimRefused, match="controller.busy"):
            store.unverified_refusals()  # it cannot say yet that nothing waits
        _unverified(service, 1)
        assert len(list((store._spool / "rejected").iterdir())) == 1
    assert store.unverified_refusals().event_id == shared.stem
    store.close()


def test_ic25_a_backlog_does_not_delay_the_waiting_record(tmp_path, clock, grants) -> None:
    """The waiting record is imported ahead of a backlog larger than one batch."""
    store = _contended_store(tmp_path, clock)
    service = _service(store, clock, GrantTableVerifier())
    with _hold_write_lock(tmp_path):
        for _ in range(_BOUND + 3):
            _refused(service, raw())
        _unverified(service, 1)
    waiting = store.unverified_refusals()
    assert _review(store, waiting.event_id) is True
    store.close()


def test_ic25_an_unusable_spool_refuses_unverified_callers_without_a_write(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """If the one record cannot be saved the caller gets ``controller.busy`` and nothing is kept."""
    store = _contended_store(tmp_path, clock)
    start = len(store._read_all("audit"))
    monkeypatch.setattr(store_module, "SPOOL_MAX_ENTRIES", 0)
    assert _refused(_service(store, clock, grants), raw(), transport=None).code == "controller.busy"
    assert len(store._read_all("audit")) == start and store.unverified_refusals().event_id is None
    store.close()


# --- transport (Telos) -----------------------------------------------------------------------


# --- IC-25: what identifies one save of the shared record ----------------------------------------

_SAVE_X, _SAVE_Y = "1" * 32, "2" * 32


def _save_twice(store: ControllerStore, tmp_path, monkeypatch, *, imported_first: bool) -> str:
    """Let two processes that saw no record save one each, equal in every field; return the id.

    The clock does not move, so also the time is equal. With ``imported_first`` the first is
    audited before the second is saved, which then finds the canonical name free.
    """
    def save() -> None:
        with closing(_hold_write_lock(tmp_path)):
            store.record_refusal("claim", "agent-a", "transport.unverified", transport_verified=False)

    event_id = store._unverified_event_id(store._db)
    save()
    if imported_first:
        assert store.drain_refusal_spool().remaining == 0
    with monkeypatch.context() as patch:
        patch.setattr(store, "_unverified_is_recorded", lambda event_id: False)
        save()
    assert len(_spool_files(tmp_path)) == (1 if imported_first else 2)
    return event_id


def _review_all(store: ControllerStore) -> list[str]:
    """Review every record that waits; return their event ids in the order shown."""
    shown = []
    while (waiting := store.unverified_refusals()).event_id is not None:
        shown.append(waiting.event_id)
        assert _review(store, waiting.event_id)
    return shown


def _lineages(store: ControllerStore, event_id: str) -> list[dict[str, str] | None]:
    """Return the decoded ``lineage`` of the record ``event_id`` and of the next number."""
    rows = [store_module._audit_row(store._db, key)
            for key in (event_id, store_module._next_shared_id(event_id))]
    return [None if row is None or row[6] is None else json.loads(row[6]) for row in rows]


@pytest.mark.parametrize("imported_first", [False, True])
def test_ic25_two_saves_with_equal_fields_are_two_records_and_two_reviews(
        tmp_path, clock, monkeypatch, imported_first: bool) -> None:
    """Each save carries its own identity in the body, and the audit row keeps it in ``lineage``."""
    store = _contended_store(tmp_path, clock)
    event_id = _save_twice(store, tmp_path, monkeypatch, imported_first=imported_first)
    bodies = [json.loads(path.read_bytes()) for path in _spool_files(tmp_path)]
    assert store.drain_refusal_spool().remaining == 0
    first, second = _lineages(store, event_id)
    assert first.keys() == {"save_id"} and second.keys() == {"save_id", "spooled_as"}
    assert second["spooled_as"] == event_id and first["save_id"] != second["save_id"]
    for identity in (first["save_id"], second["save_id"]):
        assert len(identity) == 32 and set(identity) <= set("0123456789abcdef")
    assert {body["save_id"] for body in bodies} <= {first["save_id"], second["save_id"]}
    assert _review_all(store) == [store_module._next_shared_id(event_id), event_id]
    store.close()


def test_ic25_a_replay_of_either_save_adds_no_row(tmp_path, clock, monkeypatch) -> None:
    """A crash between commit and delete, and a copy under another name, stay one record each."""
    store = _contended_store(tmp_path, clock)
    event_id = _save_twice(store, tmp_path, monkeypatch, imported_first=False)
    saved = [path.read_bytes() for path in _spool_files(tmp_path)]

    def crash_after_take(path: Path, imported) -> None:
        store._take(path.name)
        raise _Crash

    with monkeypatch.context() as patch:
        patch.setattr(store, "_remove_shared", crash_after_take)
        with pytest.raises(_Crash), store._tx(f"{event_id}.json"):
            pass
    assert store.drain_refusal_spool().remaining == 0
    rows = store._read_all("audit")
    assert len(rows) == 2
    for names in ((f"{event_id}.json", f"{event_id}.{'a' * 16}.json"),
                  (f"{event_id}.{'b' * 16}.json", f"{event_id}.json")):  # either name, either save
        for name, data in zip(names, saved, strict=True):
            (store._spool / name).write_bytes(data)
        assert store.drain_refusal_spool().remaining == 0
        assert store._read_all("audit") == rows
    assert len(_review_all(store)) == 2
    for data in saved:  # reviewed records stay reviewed
        (store._spool / f"{event_id}.json").write_bytes(data)
        assert store.drain_refusal_spool().remaining == 0
        assert store.unverified_refusals().event_id is None
    store.close()


def test_ic25_both_saves_are_imported_once_after_a_real_restore(tmp_path, clock, monkeypatch) -> None:
    """The backup holds neither record and the spool both; each enters once."""
    store = _contended_store(tmp_path, clock)
    _back_up(tmp_path)
    event_id = _save_twice(store, tmp_path, monkeypatch, imported_first=False)
    saved = {path.name: path.read_bytes() for path in _spool_files(tmp_path)}
    store.drain_refusal_spool()
    restored = _restore(store, tmp_path, clock)
    for _ in range(2):
        for name, data in saved.items():
            (restored._spool / name).write_bytes(data)
        assert restored.drain_refusal_spool().remaining == 0
        assert len(restored._read_all("audit")) == 2
    assert _review_all(restored) == [store_module._next_shared_id(event_id), event_id]
    restored.close()


@pytest.mark.parametrize("renumbered", [False, True])
@pytest.mark.parametrize(
    ("audited", "copied", "copy"),
    [(None, None, True), (_SAVE_X, _SAVE_X, True), (_SAVE_X, _SAVE_Y, False),
     (None, _SAVE_X, False), (_SAVE_X, None, False)],
    ids=["neither", "same", "different", "only-the-file", "only-the-row"],
)
def test_ic25_a_file_is_a_copy_only_when_the_identity_is_the_same(
        tmp_path, clock, renumbered: bool, audited, copied, copy: bool) -> None:
    """Equal fields alone prove nothing once one side has an identity; records without one keep on."""
    store = _contended_store(tmp_path, clock)

    def put(save_id: str | None, **override: object) -> None:
        event_id = f"{store_module._shared_prefix(store.store_id)}{0:016x}"
        extra = {} if save_id is None else {"save_id": save_id}
        path = _spool_record(store, tmp_path, "a", event_id=event_id, **extra, **override)
        path.replace(path.with_name(f"{event_id}.json"))
        assert store.drain_refusal_spool().remaining == 0

    if renumbered:
        put(None, actor="agent-z")  # takes number 0, so the next record is renumbered
    put(audited)
    rows = len(store._read_all("audit"))
    put(copied)
    assert len(store._read_all("audit")) == rows + (not copy)
    put(copied)  # once imported, the same file again is a copy
    assert len(store._read_all("audit")) == rows + (not copy)
    assert store.drain_refusal_spool().rejected == 0
    store.close()


@pytest.mark.parametrize(
    "save_id", [None, 1, ["1" * 32], "", "1" * 31, "1" * 33, "A" * 32, "g" * 32, "1" * 32 + "\n"],
    ids=["null", "number", "list", "empty", "short", "long", "upper", "not-hex", "newline"],
)
def test_ic25_a_malformed_save_id_sets_the_file_aside(tmp_path, clock, save_id) -> None:
    """The identity is checked like every other field."""
    store = _contended_store(tmp_path, clock)
    path = _spool_record(store, tmp_path, "a", save_id=save_id)
    content = path.read_bytes()
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (0, 1)
    assert _rejected(tmp_path) == {path.name: content}
    assert store._read_all("audit") == []
    store.close()


def test_ic25_cleanup_never_deletes_another_save_with_equal_fields(tmp_path, clock, monkeypatch) -> None:
    """A different save appears under the name between the read and the delete; it is kept."""
    store = _contended_store(tmp_path, clock)
    event_id = _shared_spool_file(store, tmp_path, 0)
    path = store._spool / f"{event_id}.json"
    record = json.loads(path.read_bytes())
    path.write_text(json.dumps(record | {"save_id": _SAVE_X}), encoding="utf-8")
    real = os.rename

    def swap_then_rename(src, dst) -> None:
        monkeypatch.setattr(store_module.os, "rename", real)
        path.write_text(json.dumps(record | {"save_id": _SAVE_Y}), encoding="utf-8")
        real(src, dst)

    monkeypatch.setattr(store_module.os, "rename", swap_then_rename)
    with store._tx():
        pass
    assert len(_spool_files(tmp_path)) == 1
    assert store.drain_refusal_spool().remaining == 0
    assert len(_review_all(store)) == 2
    store.close()


def test_ic25_only_the_shared_record_carries_a_save_id(tmp_path, clock) -> None:
    """Other event ids are random already."""
    store = _contended_store(tmp_path, clock)
    _refuse_under_contention(tmp_path, store, "claim")
    (path,) = _spool_files(tmp_path)
    assert "save_id" not in json.loads(path.read_bytes())
    store.close()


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


class _NoRoundId:
    """A resolver record that has no ``round_id`` at all."""


class _MissingAttribute:
    """A resolver record whose ``round_id`` property raises ``AttributeError``."""

    @property
    def round_id(self) -> str:
        """Fail like an adapter object with a bug inside."""
        raise AttributeError("broken record")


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
    lambda: RoundResolverDouble([_NoRoundId()]),
    lambda: RoundResolverDouble([_MissingAttribute()]),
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
    """IC-25: refusals are audited, unverified callers once; no proof bytes reach the database."""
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
    ]
    blob = repr(table_snapshot(store, *ALL_TABLES))
    assert secret not in blob and PROOF not in blob
    for path in Path(tmp_path / "state").rglob("*"):
        data = path.read_bytes() if path.is_file() else b""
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
    the audit table in a later write transaction, with no proof material anywhere.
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
    (record,) = _spool_files(tmp_path)
    saved = record.read_bytes()
    declare(fresh)
    assert _audit_outcomes(fresh) == []
    assert _rejected(tmp_path) == {record.name: saved}
    fresh.close()


def test_ic25_malformed_spool_record_is_kept_and_does_not_block_writes(tmp_path, clock, grants) -> None:
    """IC-25: an unreadable spool record stays for review and never blocks a transaction."""
    store = _contended_store(tmp_path, clock)
    spool = tmp_path / "state" / "c.db.refusal-audit-spool"
    prepare_private_directory(spool)
    bad = spool / f"event-{'0' * 32}.json"
    bad.write_text('{"event_id": "event-zz"}', encoding="utf-8")
    saved = bad.read_bytes()
    _refused(_service(store, clock, grants), raw(capability_proof="forged-bad"))
    assert _audit_outcomes(store) == [("agent-a", "claim", "refused:capability.invalid")]
    assert _rejected(tmp_path) == {bad.name: saved}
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
    prepare_private_directory(spool)  # an elevated runner's plain mkdir is not owned by the user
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
    """IC-25: out-of-range, mistyped, deep or oversized spool files are set aside and block nothing.

    A valid record beside them still drains; no audit row is made from a malformed one.
    """
    store = _contended_store(tmp_path, clock)
    bad = _malformed_spool_files(store, tmp_path)
    saved = {path.name: path.read_bytes() for path in bad}
    good = _spool_record(store, tmp_path, "1", occurred_at=7)
    _refused(_service(store, clock, grants), raw(capability_proof="forged-after-bad"))
    assert [row[7] for row in store._read_all("audit")].count(7) == 1
    assert len(store._read_all("audit")) == 2
    assert not good.exists()
    assert _rejected(tmp_path) == saved
    store.close()
    reopened = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    assert len(reopened._read_all("audit")) == 2
    assert _rejected(tmp_path) == saved
    reopened.close()


def test_ic25_recursion_error_while_decoding_a_spool_file_is_malformed(
    tmp_path, clock, grants, monkeypatch,
) -> None:
    """IC-25: a decoder that hits the recursion limit (older Pythons) sets the file aside for review."""
    store = _contended_store(tmp_path, clock)
    path = _spool_record(store, tmp_path, "2")
    saved = path.read_bytes()

    def too_deep(text: str) -> object:
        """Fail like a JSON decoder on deeply nested input."""
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr("orama.orchestrator_controller.store.json.loads", too_deep)
    _refused(_service(store, clock, grants), raw(capability_proof="forged-deep"))
    assert len(store._read_all("audit")) == 1
    assert _rejected(tmp_path) == {path.name: saved}
    store.close()


def test_ic25_spool_occurred_at_accepts_the_sqlite_integer_maximum(tmp_path, clock, grants) -> None:
    """IC-25: ``occurred_at`` of exactly 2**63-1 drains; one more is left for review."""
    store = _contended_store(tmp_path, clock)
    edge = _spool_record(store, tmp_path, "3", occurred_at=2**63 - 1)
    over = _spool_record(store, tmp_path, "4", occurred_at=2**63)
    saved = over.read_bytes()
    _refused(_service(store, clock, grants), raw(capability_proof="forged-edge"))
    assert 2**63 - 1 in [row[7] for row in store._read_all("audit")]
    assert not edge.exists()
    assert _rejected(tmp_path) == {over.name: saved}
    store.close()


# The documented number of spooled records one write transaction may handle.
_BOUND = 32


def _rejected(tmp_path) -> dict[str, bytes]:
    """Return set-aside spool files as original name to bytes (the random suffix removed)."""
    folder = tmp_path / "state" / "c.db.refusal-audit-spool" / "rejected"
    if not folder.is_dir():
        return {}
    return {path.name.rsplit(".", 1)[0]: path.read_bytes() for path in folder.iterdir()}


def _spool_many(store, tmp_path, count: int, *, start: int = 0, **override: object) -> list[Path]:
    """Write ``count`` spool records with distinct event ids and return their paths."""
    template = _spool_record(store, tmp_path, "7", **override)  # an id no number collides with
    record = json.loads(template.read_text(encoding="utf-8"))
    template.unlink()
    paths = []
    for number in range(start, start + count):
        record["event_id"] = f"event-{number:032x}"
        path = template.with_name(f"{record['event_id']}.json")
        path.write_text(json.dumps(record), encoding="utf-8")
        paths.append(path)
    return paths


def _count_spool_reads(monkeypatch) -> list[str]:
    """Record the name of every spool record the store reads."""
    reads: list[str] = []
    real = store_module._read_spooled_refusal

    def counting(path: Path, store_id: str):
        """Note the read, then perform it."""
        reads.append(path.name)
        return real(path, store_id)

    monkeypatch.setattr(store_module, "_read_spooled_refusal", counting)
    return reads


def _unreadable(monkeypatch, names: set[str]) -> None:
    """Make opening any file in ``names`` fail like a Windows sharing violation."""
    real = Path.open

    def guarded(self: Path, *args, **kwargs):
        """Refuse the listed names and open everything else."""
        if self.name in names:
            raise PermissionError("sharing violation")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded)


def test_ic25_one_transaction_reads_a_bounded_part_of_the_backlog(tmp_path, clock, monkeypatch) -> None:
    """IC-25: the work done under the write lock does not grow with the spool."""
    store = _contended_store(tmp_path, clock)
    _spool_many(store, tmp_path, _BOUND * 3)
    reads = _count_spool_reads(monkeypatch)
    store.record_refusal("claim", "agent-a", "capability.invalid")
    assert len(reads) == _BOUND
    assert len(_spool_files(tmp_path)) == _BOUND * 2
    assert len(store._read_all("audit")) == _BOUND + 1
    assert store_module.SPOOL_DRAIN_LIMIT == _BOUND
    store.close()


def test_ic25_claim_and_expiry_sweep_succeed_over_a_large_backlog(tmp_path, clock, grants) -> None:
    """IC-25: a claim and a lease expiry sweep commit while refusals are still waiting."""
    store = _contended_store(tmp_path, clock)
    _spool_many(store, tmp_path, _BOUND * 10)
    receipt = _service(store, clock, grants).submit(raw(), transport=ATTESTED)
    assert receipt.task_state == "claimed"
    epoch = store.acquire_maintenance("sweeper", ttl=timedelta(hours=2))
    clock.advance(3600)
    (recovered,) = store.recover_expired("sweeper", epoch, limit=10, owner_ttl=timedelta(hours=1))
    assert recovered.disposition == "pending"
    assert _spool_files(tmp_path)
    store.close()


def test_ic25_bad_spool_files_do_not_starve_good_records(tmp_path, clock) -> None:
    """IC-25: many bad files are set aside, so the good records behind them are imported."""
    store = _contended_store(tmp_path, clock)
    bad = _spool_many(store, tmp_path, _BOUND * 3, outcome="not-a-refusal")
    saved = {path.name: path.read_bytes() for path in bad}
    good = _spool_many(store, tmp_path, 5, start=10_000)
    for _ in range(4):
        declare(store)
    assert not any(path.exists() for path in [*bad, *good])
    assert len(store._read_all("audit")) == 5
    assert _rejected(tmp_path) == saved
    store.close()


def test_ic25_temporarily_unreadable_record_stays_and_is_imported_later(tmp_path, clock, monkeypatch) -> None:
    """IC-25: a record that cannot be read just now is retried, never set aside."""
    store = _contended_store(tmp_path, clock)
    (held,) = _spool_many(store, tmp_path, 1)
    with monkeypatch.context() as patch:
        _unreadable(patch, {held.name})
        declare(store)
        declare(store)
    assert held.exists() and _rejected(tmp_path) == {}
    assert store._read_all("audit") == []
    declare(store)
    assert not held.exists()
    assert len(store._read_all("audit")) == 1
    store.close()


def test_ic25_persistently_unreadable_records_do_not_starve_good_ones(tmp_path, clock, monkeypatch) -> None:
    """IC-25: more unreadable records than the bound still let later records through."""
    store = _contended_store(tmp_path, clock)
    held = _spool_many(store, tmp_path, _BOUND + 8)
    good = _spool_many(store, tmp_path, 5, start=10_000)
    _unreadable(monkeypatch, {path.name for path in held})
    for _ in range(4):
        declare(store)
    assert not any(path.exists() for path in good)
    assert all(path.exists() for path in held)
    assert _rejected(tmp_path) == {}
    store.close()


def test_ic25_bad_file_that_cannot_be_moved_is_skipped_without_failing(tmp_path, clock, monkeypatch) -> None:
    """IC-25: a failed move leaves the file, fails no transaction and is not read again."""
    store = _contended_store(tmp_path, clock)
    (stuck,) = _spool_many(store, tmp_path, 1, outcome="not-a-refusal")

    def refuse_rename(source, destination) -> None:
        """Fail like a move of a file another program holds."""
        raise PermissionError("sharing violation")

    monkeypatch.setattr("orama.orchestrator_controller.store.os.rename", refuse_rename)
    reads = _count_spool_reads(monkeypatch)
    declare(store)
    declare(store)
    assert stuck.exists()
    assert reads == [stuck.name]
    store.close()


def test_ic25_setting_aside_never_overwrites_an_earlier_file(tmp_path, clock) -> None:
    """IC-25: two bad files with the same name are both kept."""
    store = _contended_store(tmp_path, clock)
    for content in ("first", "second"):
        path = _spool_record(store, tmp_path, "5")
        path.write_text(content, encoding="utf-8")
        declare(store)
    folder = tmp_path / "state" / "c.db.refusal-audit-spool" / "rejected"
    assert sorted(path.read_bytes() for path in folder.iterdir()) == [b"first", b"second"]
    store.close()


def test_ic25_drain_method_empties_a_large_spool_and_reports_what_is_left(tmp_path, clock, monkeypatch) -> None:
    """IC-25: the operator drain imports every importable record and counts the rest."""
    store = _contended_store(tmp_path, clock)
    _spool_many(store, tmp_path, _BOUND * 3 + 4)
    _spool_many(store, tmp_path, 3, start=10_000, outcome="not-a-refusal")
    (held,) = _spool_many(store, tmp_path, 1, start=20_000)
    with monkeypatch.context() as patch:
        _unreadable(patch, {held.name})
        report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (1, 3)
    assert len(store._read_all("audit")) == _BOUND * 3 + 4
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (0, 3)
    assert len(store._read_all("audit")) == _BOUND * 3 + 5
    store.close()


def test_ic25_drain_method_stops_at_its_round_bound(tmp_path, clock) -> None:
    """IC-25: a bounded number of rounds reports the records still waiting."""
    store = _contended_store(tmp_path, clock)
    _spool_many(store, tmp_path, _BOUND * 3)
    report = store.drain_refusal_spool(max_rounds=1)
    assert (report.remaining, report.rejected) == (_BOUND * 2, 0)
    with pytest.raises(ValueError):
        store.drain_refusal_spool(max_rounds=0)
    store.close()


def test_ic25_drain_method_never_reports_an_unlistable_spool_as_empty(tmp_path, clock) -> None:
    """IC-25: a spool path that is not a directory raises instead of reporting nothing left."""
    store = _contended_store(tmp_path, clock)
    (tmp_path / "state" / "c.db.refusal-audit-spool").write_text("not a directory", encoding="utf-8")
    with pytest.raises(OSError):
        store.drain_refusal_spool()
    store.close()


def test_ic25_records_outside_a_backup_are_imported_once_after_restore(tmp_path, clock) -> None:
    """IC-25: a copy of a non-empty spool, put back beside the restored backup, imports each once.

    The C3d case: the backup is taken while records still wait. The restored database has the
    same store id, so the copied records belong to it. One record was already audited before
    the backup but its file was left behind; it must not be audited twice.
    """
    state = tmp_path / "state"
    spool = state / "c.db.refusal-audit-spool"
    store = _contended_store(tmp_path, clock)
    (leftover,) = _spool_many(store, tmp_path, 1, start=50_000)
    saved = leftover.read_bytes()
    declare(store)
    leftover.write_bytes(saved)
    waiting = _spool_many(store, tmp_path, _BOUND * 2)
    source = sqlite3.connect(state / "c.db")
    backup = sqlite3.connect(tmp_path / "backup.db")
    source.backup(backup)
    backup.close()
    source.close()
    evidence = tmp_path / "evidence-spool"
    shutil.copytree(spool, evidence)
    store.drain_refusal_spool()  # the original goes on and consumes its own spool
    store.close()
    for name in ("c.db", "c.db-wal", "c.db-shm", spool.name):
        live = state / name
        if live.exists():
            live.rename(state / f"damaged-{name}")
    shutil.copyfile(tmp_path / "backup.db", state / "c.db")
    (state / "c.db").chmod(0o600)  # the restore procedure requires a private file
    prepare_private_directory(spool)  # the restore procedure requires a private folder too
    shutil.copytree(evidence, spool, dirs_exist_ok=True)
    restored = ControllerStore(state / "c.db", clock=clock, busy_timeout=0.05)
    report = restored.drain_refusal_spool()
    assert (report.remaining, report.rejected) == (0, 0)
    imported = [row[1] for row in restored._read_all("audit")]
    assert sorted(imported) == sorted([path.stem for path in waiting] + [leftover.stem])
    restored.close()


def _refuse_under_contention(tmp_path, store: ControllerStore, operation: str) -> None:
    """Record one refusal while another connection holds the write lock."""
    blocker = _hold_write_lock(tmp_path)
    try:
        store.record_refusal(operation, "agent-a", "capability.invalid")
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()


@pytest.mark.parametrize(
    ("operation", "audited"),
    [("a" * 5000, "unknown"), ("a" * 65, "unknown"), ("a" * 64, "a" * 64),
     ("\U00020000" * 64, "\U00020000" * 64), ("\U00020000" * 5000, "unknown")],
    ids=["very-long", "one-over", "at-limit", "wide-at-limit", "wide-very-long"],
)
def test_ic25_every_spooled_record_is_one_the_drain_accepts(tmp_path, clock, operation, audited) -> None:
    """IC-25: any operation text under lock contention still reaches the audit table."""
    store = _contended_store(tmp_path, clock)
    _refuse_under_contention(tmp_path, store, operation)
    declare(store)
    assert _audit_outcomes(store) == [("agent-a", audited, "refused:capability.invalid")]
    assert _rejected(tmp_path) == {}
    store.close()


@pytest.mark.parametrize("moment", [datetime(1969, 12, 31, tzinfo=UTC), datetime(2026, 1, 1)],
                         ids=["before-epoch", "naive"])
def test_ic25_refusal_with_an_unusable_clock_is_busy_not_spooled(tmp_path, clock, moment) -> None:
    """IC-25: a record the drain would never import is not spooled; the caller gets 503."""
    store = _contended_store(tmp_path, clock)
    clock.now = moment
    with pytest.raises(ClaimRefused) as caught:
        _refuse_under_contention(tmp_path, store, "claim")
    assert caught.value.code == "controller.busy"
    assert _spool_files(tmp_path) == []
    store.close()


def test_ic25_no_directory_is_listed_while_the_write_lock_is_held(tmp_path, clock, monkeypatch) -> None:
    """IC-25: files are chosen before BEGIN, however many cannot be imported."""
    store = _contended_store(tmp_path, clock)
    held = _spool_many(store, tmp_path, _BOUND * 2)
    _spool_many(store, tmp_path, 5, start=10_000)
    for number in range(50):
        (held[0].parent / f".event-{number:032x}.tmp").write_text("partial", encoding="utf-8")
        (held[0].parent / f"note-{number}").write_text("unrelated", encoding="utf-8")
    _unreadable(monkeypatch, {path.name for path in held})
    listed: list[bool] = []
    for name in ("scandir", "listdir"):
        def watching(*args, _real=getattr(os, name)):
            """Note whether a transaction is open, then list."""
            listed.append(store._db.in_transaction)
            return _real(*args)

        monkeypatch.setattr(os, name, watching)
    for _ in range(4):
        declare(store)
    assert listed and not any(listed)
    assert len(store._read_all("audit")) == 5
    store.close()


def test_ic25_a_held_write_lock_keeps_the_retry_order(tmp_path, clock, monkeypatch) -> None:
    """IC-25: a transaction that never starts does not reorder the unreadable records."""
    store = _contended_store(tmp_path, clock)
    held = _spool_many(store, tmp_path, _BOUND + 8)
    _unreadable(monkeypatch, {path.name for path in held})
    declare(store)
    declare(store)
    order = list(store._spool_deferred)
    blocker = _hold_write_lock(tmp_path)
    try:
        with pytest.raises(ClaimRefused):
            declare(store)
    finally:
        blocker.execute("ROLLBACK")
        blocker.close()
    assert order and list(store._spool_deferred) == order
    store.close()


def test_ic25_a_chosen_file_that_is_gone_is_passed_over(tmp_path, clock, monkeypatch) -> None:
    """IC-25: a file consumed between the listing and the read fails nothing."""
    store = _contended_store(tmp_path, clock)
    (gone,) = _spool_many(store, tmp_path, 1)
    real = store._next_spool_names

    def choose_then_consume(first: str | None = None) -> list[str]:
        """Choose, then let another consumer take the file."""
        names = real(first)
        gone.unlink(missing_ok=True)
        return names

    monkeypatch.setattr(store, "_next_spool_names", choose_then_consume)
    declare(store)
    assert store._read_all("audit") == [] and not store._spool_deferred
    store.close()


class _Crash(BaseException):
    """Stands in for the process ending; no handler in the store catches it."""


def _leftover_temporary(store, tmp_path, monkeypatch, *, keep: int | None = None) -> Path:
    """Let the real writer crash before its rename, then cut its file to ``keep`` bytes."""

    def crash(*args, **kwargs) -> None:
        """End the save where the rename would start."""
        raise _Crash

    with monkeypatch.context() as patch, _hold_write_lock(tmp_path):
        patch.setattr(store_module, "safe_replace", crash)
        with pytest.raises(_Crash):
            store.record_refusal("claim", "agent-0", "capability.invalid")
    (temporary,) = store._spool.glob(".event-*.tmp")
    temporary.write_bytes(temporary.read_bytes()[:keep])
    return temporary


@pytest.mark.parametrize(("keep", "imported", "set_aside"), [(None, 1, 0), (40, 0, 1)],
                         ids=["complete", "partial"])
def test_ic25_drain_method_counts_a_leftover_temporary_file(
    tmp_path, clock, monkeypatch, keep, imported, set_aside,
) -> None:
    """IC-25: the spool is not reported empty while a temporary or other file is in it.

    Renaming a complete one to its saved event id imports it once. The temporary name itself
    is random and is not the event id. A partial one is set aside.
    """
    store = _contended_store(tmp_path, clock)
    temporary = _leftover_temporary(store, tmp_path, monkeypatch, keep=keep)
    (temporary.parent / "note").write_text("unrelated", encoding="utf-8")
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected, report.other) == (0, 0, 2)
    event_id = "event-" + "0" * 32
    if keep is None:
        event_id = json.loads(temporary.read_bytes())["event_id"]
        assert event_id != temporary.name[1:-4]
    temporary.rename(temporary.with_name(f"{event_id}.json"))
    for _ in range(2):
        report = store.drain_refusal_spool()
        assert (report.remaining, report.rejected, report.other) == (0, set_aside, 1)
        assert len(store._read_all("audit")) == imported
    store.close()


@pytest.mark.parametrize(("failures", "left"), [(1, 0), (2, 1)], ids=["once", "twice"])
@pytest.mark.parametrize("name_taken", [False, True], ids=["own-name", "spare-name"])
def test_ic25_a_saved_record_leaves_no_temporary_name(
    tmp_path, clock, monkeypatch, failures, left, name_taken,
) -> None:
    """IC-25: the POSIX save tries again to remove its old name, and never fails the caller for it.

    If that fails too, the record is still saved once and the operator's report counts the file.
    """
    store = _contended_store(tmp_path, clock)
    real_rename, real_unlink = private_store._rename, os.unlink
    refused: list[str] = []

    def rename_as_on_posix(*args, **kwargs) -> None:
        """Run the real hard-link branch, also on Windows."""
        with monkeypatch.context() as patch:
            patch.setattr(private_store, "_is_windows", lambda: False)
            real_rename(*args, **kwargs)

    def refuse_first(path, *args, **kwargs) -> None:
        """Refuse to remove a temporary name the first ``failures`` times."""
        if Path(path).name.endswith(".tmp") and len(refused) < failures:
            refused.append(Path(path).name)
            raise OSError("busy")
        real_unlink(path, *args, **kwargs)

    event_id = "event-" + "a" * 32
    if name_taken:
        store._ensure_spool_directory()
        (store._spool / f"{event_id}.json").write_text("other", encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(private_store, "_rename", rename_as_on_posix)
        patch.setattr(os, "unlink", refuse_first)
        store._spool_refusal(event_id, actor="agent-0", action="claim", outcome="refused:capability.invalid")
    assert len(refused) == failures
    assert len(list(store._spool.glob(".event-*.tmp"))) == left
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected, report.other) == (0, int(name_taken), left)
    assert len(store._read_all("audit")) == 1
    store.close()


@pytest.mark.parametrize("step", ["rename", "flush"])
def test_ic25_a_failed_save_leaves_no_temporary_file(tmp_path, clock, grants, monkeypatch, step) -> None:
    """IC-25: callers who retry while the save keeps failing do not fill the spool."""
    store = _contended_store(tmp_path, clock)

    def fail(*args, **kwargs) -> None:
        """Fail like a full or read-only volume."""
        raise OSError("no space")

    with monkeypatch.context() as patch:
        patch.setattr(*((store_module, "safe_replace") if step == "rename" else (store_module.os, "fsync")), fail)
        for _ in range(3):
            assert _refused(_service(store, clock, grants), raw(), transport=None).code == "controller.busy"
    assert list(store._spool.iterdir()) == []
    store.close()


def test_refusal_messages_carry_only_the_code(store, clock, grants) -> None:
    """A refusal's text is its code; no request content travels with it."""
    refusal = _refused(_service(store, clock, grants), raw(capability_proof="forged-xyz"))
    assert str(refusal) == "capability.invalid"


def test_service_requires_an_opaque_audience(store, clock) -> None:
    """The controller audience is an opaque identifier."""
    with pytest.raises(ValueError):
        ControllerService(store, audience="/controller", clock=clock)


@pytest.mark.parametrize("length", [65, 5000, 60_000], ids=["over-name-limit", "over-writer-size", "near-read-size"])
def test_ic25_long_action_spooled_by_earlier_code_is_still_imported(tmp_path, clock, length) -> None:
    """IC-25: a record longer than the writer now allows, in its name or as a file, is not lost."""
    store = _contended_store(tmp_path, clock)
    path = _spool_record(store, tmp_path, "9", action="a" * length)
    declare(store)
    assert not path.exists() and _rejected(tmp_path) == {}
    assert len(store._read_all("audit")) == 1
    store.close()


def test_ic25_record_over_the_read_limit_is_set_aside_unchanged(tmp_path, clock) -> None:
    """IC-25: reading stays bounded; a larger file is kept and reported, never imported or deleted."""
    store = _contended_store(tmp_path, clock)
    path = _spool_record(store, tmp_path, "9", action="a" * 70_000)
    content = path.read_bytes()
    report = store.drain_refusal_spool()
    assert (report.remaining, report.rejected, report.other) == (0, 1, 0)
    assert [kept.read_bytes() for kept in (path.parent / "rejected").iterdir()] == [content]
    assert store._read_all("audit") == []
    store.close()


def test_ic25_rolled_back_transaction_keeps_the_spooled_record(tmp_path, clock) -> None:
    """IC-25: a transaction that fails after importing a record leaves its file for the next one."""
    store = _contended_store(tmp_path, clock)
    (record,) = _spool_many(store, tmp_path, 1)
    with pytest.raises(RuntimeError, match="caller failed"):
        with store._tx():
            raise RuntimeError("caller failed")
    assert record.exists() and store._read_all("audit") == []
    declare(store)
    assert not record.exists() and len(store._read_all("audit")) == 1
    store.close()


class _CommitFails:
    """A connection whose COMMIT always finds the database locked."""

    def __init__(self, db: sqlite3.Connection) -> None:
        """Wrap the real connection."""
        self._real = db

    def execute(self, sql: str, *args):
        """Refuse COMMIT and pass every other statement on."""
        if sql == "COMMIT":
            raise sqlite3.OperationalError("database is locked")
        return self._real.execute(sql, *args)


class _CommitReportsAnError(_CommitFails):
    """A connection whose COMMIT is durable, or is undone, and reports an I/O error either way."""

    def __init__(self, db: sqlite3.Connection, *, durable: bool) -> None:
        """Wrap the real connection; ``durable`` says whether the commit really happened."""
        super().__init__(db)
        self._durable = durable

    def execute(self, sql: str, *args):
        """Finish COMMIT one way or the other, then raise; pass other statements on."""
        if sql != "COMMIT":
            return self._real.execute(sql, *args)
        self._real.execute("COMMIT" if self._durable else "ROLLBACK")
        raise sqlite3.OperationalError("disk I/O error")


@pytest.mark.parametrize("durable", [True, False], ids=["durable", "undone"])
def test_ic25_refusal_with_an_uncertain_commit_is_audited_once(
    tmp_path, clock, monkeypatch, durable: bool
) -> None:
    """IC-25: the spooled copy is the same record as the row that may have been committed."""
    store = _contended_store(tmp_path, clock)
    with monkeypatch.context() as patch:
        patch.setattr(store, "_db", _CommitReportsAnError(store._db, durable=durable))
        store.record_refusal("claim", "agent-a", "capability.invalid")
    assert len(store._read_all("audit")) == (1 if durable else 0)
    clock.advance(seconds=5)
    declare(store)
    assert len(store._read_all("audit")) == 1
    assert _rejected(tmp_path) == {} and store._next_spool_names() == []
    store.close()


def test_ic25_failed_commit_keeps_the_spooled_record(tmp_path, clock, monkeypatch) -> None:
    """IC-25: when COMMIT fails the file stays, and the record is audited once afterwards."""
    store = _contended_store(tmp_path, clock)
    (record,) = _spool_many(store, tmp_path, 1)
    with monkeypatch.context() as patch:
        patch.setattr(store, "_db", _CommitFails(store._db))
        with pytest.raises(ClaimRefused, match="controller.busy"):
            declare(store)
    assert record.exists() and store._read_all("audit") == []
    declare(store)
    assert not record.exists() and len(store._read_all("audit")) == 1
    store.close()


def test_ic25_two_drainers_that_chose_the_same_file_audit_it_once(tmp_path, clock, monkeypatch) -> None:
    """IC-25: the second drainer passes over a file the first one has already consumed.

    Covers both orders: the file is gone, and the file is back because its removal failed.
    """
    first = _contended_store(tmp_path, clock)
    second = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
    (record,) = _spool_many(first, tmp_path, 1)
    saved = record.read_bytes()
    chosen = first._next_spool_names()
    assert chosen == [record.name]
    declare(second)
    assert not record.exists()
    monkeypatch.setattr(first, "_next_spool_names", lambda name=None: chosen)
    declare(first)
    assert len(first._read_all("audit")) == 1
    record.write_bytes(saved)
    declare(first)
    assert not record.exists() and _rejected(tmp_path) == {}
    assert len(first._read_all("audit")) == 1
    second.close()
    first.close()


@contextmanager
def _widened(folder: Path):
    """Let other users read ``folder`` for a while, using real permissions."""
    if os.name == "nt":
        everyone = "*S-1-1-0"
        subprocess.run(["icacls", str(folder), "/grant", f"{everyone}:(OI)(CI)R"],
                       check=True, capture_output=True)
    else:
        folder.chmod(0o755)
    try:
        yield
    finally:
        if os.name == "nt":
            subprocess.run(["icacls", str(folder), "/remove", everyone], check=True, capture_output=True)
        else:
            folder.chmod(0o700)


def _link_folder(link: Path, target: Path) -> None:
    """Point ``link`` at ``target``: a junction on Windows, which needs no privilege."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
    else:
        link.symlink_to(target, target_is_directory=True)


def test_ic25_unsafe_spool_is_refused_for_a_write(tmp_path, clock) -> None:
    """IC-25: nothing is spooled into a folder others can read; the caller gets 503."""
    store = _contended_store(tmp_path, clock)
    spool = tmp_path / "state" / "c.db.refusal-audit-spool"
    prepare_private_directory(spool)
    with _widened(spool):
        with pytest.raises(ClaimRefused) as caught:
            _refuse_under_contention(tmp_path, store, "claim")
        assert (caught.value.code, caught.value.status) == ("controller.busy", 503)
        assert list(spool.iterdir()) == []
        with pytest.raises(PermissionError):
            store.drain_refusal_spool()
    store.close()


def test_ic25_records_in_an_unsafe_spool_wait_until_it_is_private(tmp_path, clock) -> None:
    """IC-25: an unsafe spool is neither drained nor changed, and fails no transaction."""
    store = _contended_store(tmp_path, clock)
    (record,) = _spool_many(store, tmp_path, 1)
    saved = record.read_bytes()
    with _widened(record.parent):
        declare(store)
        store.close()
        store = ControllerStore(tmp_path / "state" / "c.db", clock=clock, busy_timeout=0.05)
        declare(store)
        with pytest.raises(PermissionError):
            store.drain_refusal_spool()
        assert store._read_all("audit") == []
        assert record.read_bytes() == saved
        assert not (record.parent / "rejected").exists()
    declare(store)
    declare(store)
    assert not record.exists() and len(store._read_all("audit")) == 1
    store.close()


def test_ic25_unsafe_rejected_folder_is_not_used(tmp_path, clock) -> None:
    """IC-25: a bad file is not moved into a ``rejected`` folder others can read."""
    store = _contended_store(tmp_path, clock)
    (bad,) = _spool_many(store, tmp_path, 1, outcome="not-a-refusal")
    folder = bad.parent / "rejected"
    prepare_private_directory(folder)
    with _widened(folder):
        declare(store)
        assert bad.exists() and list(folder.iterdir()) == []
        with pytest.raises(PermissionError):
            store.drain_refusal_spool()
    store.close()


@pytest.mark.parametrize("fault", ["linked", "widened"])
def test_ic25_unsafe_rejected_folder_is_not_counted(tmp_path, clock, monkeypatch, fault: str) -> None:
    """IC-25: the room check refuses an unsafe ``rejected`` folder without listing it."""
    store = _contended_store(tmp_path, clock)
    (record,) = _spool_many(store, tmp_path, 1)
    folder, target = record.parent / "rejected", tmp_path / "state" / "elsewhere"
    prepare_private_directory(target if fault == "linked" else folder)
    if fault == "linked":
        _link_folder(folder, target)
    listed: list[Path] = []
    real = store_module._list_names
    monkeypatch.setattr(store_module, "_list_names",
                        lambda path, wanted: (listed.append(path), real(path, wanted))[1])
    with _widened(folder) if fault == "widened" else nullcontext():
        with pytest.raises(ClaimRefused, match="controller.busy"):
            _refuse_under_contention(tmp_path, store, "claim")
    assert folder not in listed and _spool_files(tmp_path) == [record]
    store.close()


def test_ic25_spool_folders_are_created_private(tmp_path, clock) -> None:
    """IC-25: the spool and ``rejected`` folders the store creates pass the private check."""
    store = _contended_store(tmp_path, clock)
    _refuse_under_contention(tmp_path, store, "claim")
    (record,) = _spool_files(tmp_path)
    validate_private_directory(record.parent)
    record.write_text("bad", encoding="utf-8")
    declare(store)
    validate_private_directory(record.parent / "rejected")
    store.close()


def test_ic25_linked_spool_folder_is_never_used(tmp_path, clock) -> None:
    """IC-25: a junction or symlink at the spool path is refused, even to a private folder."""
    store = _contended_store(tmp_path, clock)
    (record,) = _spool_many(store, tmp_path, 1)
    spool, target = record.parent, record.parent.with_name("elsewhere")
    spool.rename(target)
    _link_folder(spool, target)
    declare(store)
    with pytest.raises(PermissionError):
        store.drain_refusal_spool()
    with pytest.raises(ClaimRefused, match="controller.busy"):
        _refuse_under_contention(tmp_path, store, "claim")
    assert store._read_all("audit") == []
    assert [path.name for path in target.iterdir()] == [record.name]
    store.close()


@pytest.mark.parametrize("held", ["record", "temporary", "rejected"])
def test_ic25_full_spool_is_a_determinate_busy_until_it_is_drained(
    tmp_path, clock, monkeypatch, held: str,
) -> None:
    """IC-25: at the entry limit nothing is added or lost; with room again, spooling resumes."""
    monkeypatch.setattr(store_module, "SPOOL_MAX_ENTRIES", 3)
    store = _contended_store(tmp_path, clock)
    records = _spool_many(store, tmp_path, 2)
    spool = records[0].parent
    extra = {"record": spool / f"event-{'e' * 32}.json", "temporary": spool / ".event-x.tmp",
             "rejected": spool / "rejected" / "event-x.json.0"}[held]
    if held == "rejected":
        prepare_private_directory(extra.parent)
    extra.write_text("held", encoding="utf-8")
    before = sorted(path.relative_to(spool) for path in spool.rglob("*"))
    with pytest.raises(ClaimRefused) as caught:
        _refuse_under_contention(tmp_path, store, "claim")
    assert (caught.value.code, caught.value.status) == ("controller.busy", 503)
    assert sorted(path.relative_to(spool) for path in spool.rglob("*")) == before
    store.drain_refusal_spool()  # two records leave; the third entry stays or is set aside
    assert len(store._read_all("audit")) == 2
    _refuse_under_contention(tmp_path, store, "claim")
    assert len(_spool_files(tmp_path)) == 1
    store.close()


def test_ic25_spooled_record_gets_its_name_durably(tmp_path, clock, monkeypatch) -> None:
    """IC-25: the final rename of a spooled record asks for power-loss durability."""
    real, durable = store_module.safe_replace, []

    def replace(src, dst, **options) -> None:
        """Note the durability option, then rename for real."""
        durable.append(options.get("durable"))
        real(src, dst, **options)

    monkeypatch.setattr(store_module, "safe_replace", replace)
    store = _contended_store(tmp_path, clock)
    _refuse_under_contention(tmp_path, store, "claim")
    assert durable == [True] and len(_spool_files(tmp_path)) == 1
    store.close()


def test_ic25_archiving_rejected_files_restores_room_in_a_full_spool(
    tmp_path, clock, monkeypatch,
) -> None:
    """IC-25: a drain cannot free room taken by ``rejected``; moving its files out does."""
    monkeypatch.setattr(store_module, "SPOOL_MAX_ENTRIES", 2)
    store = _contended_store(tmp_path, clock)
    for path in _spool_many(store, tmp_path, 2):
        path.write_text("malformed", encoding="utf-8")
    assert store.drain_refusal_spool().rejected == 2
    with pytest.raises(ClaimRefused) as caught:
        _refuse_under_contention(tmp_path, store, "claim")
    assert caught.value.code == "controller.busy"
    archive = tmp_path / "archive"
    archive.mkdir()
    rejected = tmp_path / "state" / "c.db.refusal-audit-spool" / "rejected"
    for path in sorted(rejected.iterdir()):
        path.rename(archive / path.name)
    _refuse_under_contention(tmp_path, store, "claim")
    assert len(_spool_files(tmp_path)) == 1 and len(list(archive.iterdir())) == 2
    store.close()
