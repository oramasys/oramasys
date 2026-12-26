"""Explicit, fenced takeover of a run whose process was lost.

A SIGKILLed run leaves no terminal receipt: only the running ``AdmissionGraphRunner`` writes one.
``recover_lost_run`` is the operator-invoked answer. It takes the lease over (fencing the old holder),
lets accounting recovery classify holds without invoking anything, and records a conservative
terminal. It never replays a node, never creates a lease for an unknown run, and is idempotent.
"""

from __future__ import annotations

import os
import queue
import signal
import sqlite3
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from orama.graph.execution_guard import LeaseFenced, StepLedger
from orama.graph.lost_run_recovery import LOST_RUN_REASON, LostRunRefused, recover_lost_run
from orama.graph.run_control import RunControl, TerminalOutcome, TerminalReceipt

ROOT = Path(__file__).resolve().parents[3]
OWNER = "control-plane"
# SIGKILL on POSIX. Windows has no SIGKILL: os.kill() there calls TerminateProcess with this value as the
# exit code, and 9 (unlike kill()'s fixed 1) cannot be mistaken for an ordinary interpreter failure.
_KILL_SIGNAL = getattr(signal, "SIGKILL", 9)
_KILLED_RETURNCODE = _KILL_SIGNAL if os.name == "nt" else -_KILL_SIGNAL

CHILD = textwrap.dedent(
    """
    import asyncio, sys, time
    from pathlib import Path
    from perpetua_core import END, START, MiniGraph, PerpetuaState
    from orama.graph.admission import AdmissionRequirements
    from orama.graph.admission_runtime import AdmissionGraphRunner
    from orama.graph.execution_guard import StepLedger
    from orama.graph.run_control import RunControl
    from tests.test_admission_decision import binding, context, providers

    store_dir, window = sys.argv[1:3]
    tmp = Path(store_dir)

    def mark(name):
        print(name, flush=True)
        while True:  # block until the parent kills us
            time.sleep(60)

    class Delivery:
        def __init__(self, run_id):
            print("RUN_ID", run_id, flush=True)
        def healthy(self):
            return True
        async def on_observation(self, observation):
            if window == "in-sink" and str(observation.event.kind) == "node.end":
                mark("IN-SINK")

    def node_a(state):
        with open(tmp / "calls.txt", "a") as handle:
            handle.write("a\\n")
        if window == "in-node":
            mark("IN-NODE")
        return {"scratchpad": {"a": True}}

    graph = MiniGraph()
    graph.add_node("a", node_a)
    graph.add_edge(START, "a").add_edge("a", END)
    owner_providers, clock = providers()
    store = tmp / "shared.sqlite3"
    runner = AdmissionGraphRunner(
        binding=binding(), providers=owner_providers, ledger=StepLedger(store),
        run_control=RunControl(store_path=store), context_from_state=lambda _s: context(run_id="client-run"),
        max_steps=8,
        requirements=AdmissionRequirements.for_effects(model_dispatch=True, endpoint_purposes=("model_egress",)),
        clock=clock, run_delivery_factory=lambda run_id: Delivery(run_id),
    )
    asyncio.run(runner.for_authenticated_principal("control-plane").invoke(graph.compile(), PerpetuaState(session_id="run-1")))
    print("COMPLETED", flush=True)
    """
)


def _child_env() -> dict[str, str]:
    """Import this worktree's sources in the child, exactly as the other crash tests do."""
    env = os.environ.copy()
    paths = [str(ROOT / "src")]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    return env


def _run_child(tmp_path: Path, window: str) -> tuple[str, str | None, int | None]:
    """Run the real runner until ``window`` blocks, SIGKILL it, and return (run_id, marker, rc)."""
    process = subprocess.Popen(
        [sys.executable, "-u", "-c", CHILD, str(tmp_path), window],
        cwd=ROOT, env=_child_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    lines: queue.Queue[str | None] = queue.Queue()

    def pump() -> None:
        """Forward the child's stdout lines to the queue so the parent never blocks on a buffer."""
        assert process.stdout is not None
        for line in process.stdout:
            lines.put(line.rstrip("\n"))
        lines.put(None)

    threading.Thread(target=pump, daemon=True).start()
    run_id = marker = None
    try:
        while True:
            line = lines.get(timeout=30)
            if line is None:
                break
            if line.startswith("RUN_ID"):
                run_id = line.split()[1]
            elif line.startswith("IN-") or line == "COMPLETED":
                marker = line
                break
    except queue.Empty:
        pass
    if process.poll() is None and marker not in (None, "COMPLETED"):
        os.kill(process.pid, _KILL_SIGNAL)
    try:
        process.wait(timeout=15)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    stderr = process.stderr.read() if process.stderr is not None else ""
    assert run_id is not None, f"child never reported a run id: {stderr}"
    expected = {"in-node": "IN-NODE", "in-sink": "IN-SINK", "none": "COMPLETED"}[window]
    assert marker == expected, f"child exited before {expected} (rc={process.returncode}): {stderr}"
    return run_id, marker, process.returncode


def test_child_failure_after_run_id_but_before_marker_fails_the_harness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run id alone does not prove the child reached the requested execution window."""
    monkeypatch.setattr(
        sys.modules[__name__],
        "CHILD",
        "import sys; print('RUN_ID partial-run', flush=True); "
        "print('failed before marker', file=sys.stderr, flush=True); sys.exit(7)",
    )

    with pytest.raises(AssertionError, match=r"child exited before IN-NODE \(rc=7\): failed before marker"):
        _run_child(tmp_path, "in-node")


def _open(tmp_path: Path) -> tuple[StepLedger, RunControl]:
    """Open fresh handles on the shared store, as a recovering operator process would."""
    store = tmp_path / "shared.sqlite3"
    return StepLedger(store), RunControl(store_path=store)


def _node_calls(tmp_path: Path) -> list[str]:
    """Return the recorded node executions (the no-replay witness)."""
    marker = tmp_path / "calls.txt"
    return marker.read_text().split() if marker.exists() else []


def _lease_rows(tmp_path: Path) -> list[tuple[str, int]]:
    """Return (run_id, epoch) for every lease in the store."""
    with sqlite3.connect(tmp_path / "shared.sqlite3") as db:
        return [(str(r[0]), int(r[1])) for r in db.execute("SELECT run_id, epoch FROM leases")]


def test_a_run_killed_in_its_node_gets_a_conservative_terminal_without_replay(tmp_path: Path) -> None:
    """Real SIGKILL inside the node after durable START: unknown terminal, unresolved attempt, no replay."""
    run_id, marker, returncode = _run_child(tmp_path, "in-node")
    assert marker == "IN-NODE" and returncode == _KILLED_RETURNCODE
    ledger, control = _open(tmp_path)
    assert control.terminal_receipt(run_id) is None  # the reported gap: no terminal exists

    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt.outcome == "unknown"
    assert receipt.reason == LOST_RUN_REASON == "run.process_lost"
    assert receipt.unresolved_attempts == ("node::a::0",)
    assert receipt.epoch == 2
    assert ledger.hold_state(run_id, "node::a::0") == "unknown"
    assert _node_calls(tmp_path) == ["a"]  # takeover invoked nothing
    assert control.terminal_receipt(run_id) == receipt


def test_a_run_killed_during_critical_delivery_is_unknown_with_nothing_unresolved(tmp_path: Path) -> None:
    """All attempts settled but the run never finished: still unknown, never completed."""
    run_id, marker, _ = _run_child(tmp_path, "in-sink")
    assert marker == "IN-SINK"
    ledger, control = _open(tmp_path)

    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt.outcome == "unknown" and receipt.reason == LOST_RUN_REASON
    assert receipt.unresolved_attempts == ()
    assert ledger.hold_state(run_id, "node::a::0") == "settled"
    assert _node_calls(tmp_path) == ["a"]


def test_recovery_is_idempotent_and_does_not_advance_the_epoch(tmp_path: Path) -> None:
    """A second call returns the same receipt; a retry must not fence anyone again."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, control = _open(tmp_path)
    first = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    ledger2, control2 = _open(tmp_path)
    second = recover_lost_run(ledger=ledger2, run_control=control2, run_id=run_id, principal=OWNER)

    assert second == first
    assert _lease_rows(tmp_path) == [(run_id, 2)]


def test_a_completed_run_is_returned_unchanged(tmp_path: Path) -> None:
    """Recovery never touches a run that already finished."""
    run_id, marker, returncode = _run_child(tmp_path, "none")
    assert marker == "COMPLETED" and returncode == 0
    ledger, control = _open(tmp_path)
    before = control.terminal_receipt(run_id)
    assert before is not None and before.outcome == "completed"

    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt == before
    assert _lease_rows(tmp_path) == [(run_id, 1)]


def test_an_unknown_run_is_refused_and_no_lease_is_fabricated(tmp_path: Path) -> None:
    """open_lease would create a lease for any id; recovery must refuse before reaching it."""
    ledger, control = _open(tmp_path)

    with pytest.raises(LostRunRefused):
        recover_lost_run(ledger=ledger, run_control=control, run_id="never-existed", principal=OWNER)

    assert _lease_rows(tmp_path) == []
    assert control.terminal_receipt("never-existed") is None


def test_an_owned_run_with_no_lease_is_refused_and_no_lease_is_created(tmp_path: Path) -> None:
    """Killed between owner registration and lease open: nothing started, nothing to recover."""
    ledger, control = _open(tmp_path)
    control.register_run(run_id="owned-but-never-leased", owner_principal=OWNER)

    with pytest.raises(LostRunRefused) as refusal:
        recover_lost_run(ledger=ledger, run_control=control, run_id="owned-but-never-leased", principal=OWNER)

    assert refusal.value.code == "run.no_lease"
    assert _lease_rows(tmp_path) == []
    assert control.terminal_receipt("owned-but-never-leased") is None


def test_a_non_owner_is_refused_and_the_run_is_untouched(tmp_path: Path) -> None:
    """Same authority rule as stop: only the run's registered owner may take it over."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, control = _open(tmp_path)

    with pytest.raises(LostRunRefused):
        recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal="someone-else")

    assert _lease_rows(tmp_path) == [(run_id, 1)]
    assert control.terminal_receipt(run_id) is None
    assert ledger.hold_state(run_id, "node::a::0") != "unknown"  # recovery did not run


def test_the_original_holder_is_fenced_and_cannot_write_a_second_terminal(tmp_path: Path) -> None:
    """If the 'lost' process was merely slow, takeover must stop it from committing or terminating."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, control = _open(tmp_path)
    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    with pytest.raises(LeaseFenced):
        ledger.check(run_id, 1)  # the old holder's epoch
    with pytest.raises(ValueError):
        control.record_runtime_terminal(run_id=run_id, epoch=1, outcome="completed", reason="run.completed")
    assert control.terminal_receipt(run_id) == receipt


def test_two_concurrent_recoverers_converge_on_one_terminal(tmp_path: Path) -> None:
    """Racing operators must produce exactly one receipt, and both must see it."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    results: list[object] = []

    def attempt() -> None:
        """One competing recoverer on its own store handles."""
        ledger, control = _open(tmp_path)
        try:
            results.append(recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER))
        except Exception as error:  # noqa: BLE001 - a loser may legitimately see a retryable error
            results.append(error)

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    ledger, control = _open(tmp_path)
    final = control.terminal_receipt(run_id)
    assert final is not None and final.outcome == "unknown"
    receipts = [r for r in results if not isinstance(r, Exception)]
    assert receipts and all(r == final for r in receipts)
    # A loser may only fail with the documented retryable fencing outcome, never an arbitrary error.
    assert all(isinstance(r, LeaseFenced) for r in results if isinstance(r, Exception))
    # And a retry converges on the canonical receipt without advancing the epoch again.
    epoch_before = _lease_rows(tmp_path)
    assert recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER) == final
    assert _lease_rows(tmp_path) == epoch_before
    with sqlite3.connect(tmp_path / "shared.sqlite3") as db:
        assert db.execute("SELECT COUNT(*) FROM terminal_receipts WHERE run_id = ?", (run_id,)).fetchone()[0] == 1


def test_mismatched_stores_are_rejected_before_any_state_changes(tmp_path: Path) -> None:
    """A ledger and a run control on different databases must never be half-mutated."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, _ = _open(tmp_path)
    other = tmp_path / "other.sqlite3"
    foreign_control = RunControl(store_path=other)

    with pytest.raises(LostRunRefused) as refusal:
        recover_lost_run(ledger=ledger, run_control=foreign_control, run_id=run_id, principal=OWNER)

    assert refusal.value.code == "run.store_mismatch"
    assert _lease_rows(tmp_path) == [(run_id, 1)]  # the real store was not fenced
    assert foreign_control.terminal_receipt(run_id) is None
    assert foreign_control.owner_principal(run_id) is None


def test_takeover_is_compare_and_set_on_the_epoch(tmp_path: Path) -> None:
    """open_lease with a stale expected epoch must refuse and must not advance the epoch."""
    ledger = StepLedger(tmp_path / "shared.sqlite3")
    epoch = ledger.open_lease("cas-run", max_steps=4)

    with pytest.raises(LeaseFenced):
        ledger.open_lease("cas-run", max_steps=4, expected_epoch=epoch + 5)
    assert ledger.lease_snapshot("cas-run") == (epoch, 4)

    assert ledger.open_lease("cas-run", max_steps=4, expected_epoch=epoch) == epoch + 1


def test_a_recovery_that_died_after_fencing_is_completed_by_a_retry(tmp_path: Path) -> None:
    """Crash after the lease was taken over but before accounting ran: a retry finishes the job."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, control = _open(tmp_path)
    epoch, max_steps = ledger.lease_snapshot(run_id)
    ledger.open_lease(run_id, max_steps=max_steps, expected_epoch=epoch)  # the dead recoverer's only step

    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt.outcome == "unknown" and receipt.reason == LOST_RUN_REASON
    assert receipt.unresolved_attempts == ("node::a::0",)
    assert receipt.epoch == epoch + 2  # one more fence, over a dead recoverer: safe and bounded
    assert ledger.hold_state(run_id, "node::a::0") == "unknown"
    assert _node_calls(tmp_path) == ["a"]


def test_a_recovery_that_died_after_accounting_is_completed_by_a_retry(tmp_path: Path) -> None:
    """Crash after accounting recovery but before the terminal: classification is not repeated or lost."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    ledger, control = _open(tmp_path)
    epoch, max_steps = ledger.lease_snapshot(run_id)
    taken = ledger.open_lease(run_id, max_steps=max_steps, expected_epoch=epoch)
    first = ledger.recover_accounting(run_id, taken)
    assert first.unknown == ("node::a::0",)

    receipt = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt.unresolved_attempts == ("node::a::0",)
    assert ledger.hold_state(run_id, "node::a::0") == "unknown"
    assert receipt.outcome == "unknown" and receipt.reason == LOST_RUN_REASON
    assert _node_calls(tmp_path) == ["a"]


def test_the_child_script_uses_the_real_runner() -> None:
    """Guard against this suite quietly degrading to the ledger-only harness."""
    assert "AdmissionGraphRunner" in CHILD and "run_with_plugins" not in CHILD
    assert "perpetua_core" in CHILD


class _RacingLedger(StepLedger):
    """A ledger whose lease snapshot is followed by a competing action, to land a race exactly there."""

    def __init__(self, path: Path, after_snapshot) -> None:  # noqa: ANN001 - test double
        """Remember the one-shot action to run right after the first snapshot read."""
        super().__init__(path)
        self._after_snapshot = after_snapshot

    def lease_snapshot(self, run_id: str):  # noqa: ANN201 - mirrors the base signature
        """Read the snapshot, then let a competitor act before the caller can use it."""
        snapshot = super().lease_snapshot(run_id)
        hook, self._after_snapshot = self._after_snapshot, None
        if hook is not None:
            hook()
        return snapshot


def test_a_competitor_that_bumps_the_epoch_after_the_snapshot_is_not_fenced_by_us(tmp_path: Path) -> None:
    """Our takeover is compare-and-set: a stale snapshot must lose, not fence the competitor."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    store = tmp_path / "shared.sqlite3"
    control = RunControl(store_path=store)
    competitor = StepLedger(store)
    racing = _RacingLedger(
        store, lambda: competitor.open_lease(run_id, max_steps=competitor.lease_snapshot(run_id)[1])
    )

    with pytest.raises(LeaseFenced):
        recover_lost_run(ledger=racing, run_control=control, run_id=run_id, principal=OWNER)

    assert _lease_rows(tmp_path) == [(run_id, 2)]  # only the competitor's bump; ours did not fence it
    assert control.terminal_receipt(run_id) is None


def test_epoch_steal_after_accounting_is_reported_as_retryable_fencing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A competing takeover between accounting and terminal write must be retryable."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    store = tmp_path / "shared.sqlite3"
    ledger, control = _open(tmp_path)
    competitor = StepLedger(store)
    record_terminal = control.record_runtime_terminal

    def steal_epoch_then_record(
        *, run_id: str, epoch: int, outcome: TerminalOutcome, reason: str
    ) -> TerminalReceipt:
        """Advance the lease after our accounting but before our terminal transaction."""
        snapshot = ledger.lease_snapshot(run_id)
        assert snapshot is not None
        competitor.open_lease(
            run_id, max_steps=snapshot[1], expected_epoch=epoch
        )
        return record_terminal(run_id=run_id, epoch=epoch, outcome=outcome, reason=reason)

    monkeypatch.setattr(control, "record_runtime_terminal", steal_epoch_then_record)

    with pytest.raises(LeaseFenced):
        recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)

    assert _lease_rows(tmp_path) == [(run_id, 3)]
    assert control.terminal_receipt(run_id) is None

    monkeypatch.setattr(control, "record_runtime_terminal", record_terminal)
    retry = recover_lost_run(ledger=ledger, run_control=control, run_id=run_id, principal=OWNER)
    assert retry.epoch == 4 and retry.outcome == "unknown"
    assert _node_calls(tmp_path) == ["a"]


def test_a_competitor_that_finishes_first_makes_us_return_its_receipt(tmp_path: Path) -> None:
    """Losing the race to a recoverer that wrote the terminal returns that canonical receipt."""
    run_id, _, _ = _run_child(tmp_path, "in-node")
    store = tmp_path / "shared.sqlite3"
    control = RunControl(store_path=store)
    competitor_ledger, competitor_control = StepLedger(store), RunControl(store_path=store)
    winners: list = []
    racing = _RacingLedger(
        store,
        lambda: winners.append(
            recover_lost_run(
                ledger=competitor_ledger, run_control=competitor_control, run_id=run_id, principal=OWNER
            )
        ),
    )

    receipt = recover_lost_run(ledger=racing, run_control=control, run_id=run_id, principal=OWNER)

    assert receipt == winners[0]
    assert _lease_rows(tmp_path) == [(run_id, 2)]  # exactly one takeover happened in total
