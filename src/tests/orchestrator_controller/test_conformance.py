"""C3c: doc 68 section 10/10.1 and IC-1..IC-29 conformance for this slice.

Each IC that this slice reaches has a test here or in a sibling module; the contract
document's section 9 maps every IC to its evidence or records it as out of slice.
"""
from __future__ import annotations

import ast
import contextlib
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
from datetime import timedelta
from pathlib import Path
from types import MappingProxyType

import pytest

import orama.orchestrator_controller as controller_package
from orama.orchestrator_controller.application import ApplicationAdapter
from orama.orchestrator_controller.envelope import ClaimRequest
from orama.orchestrator_controller.outbox import OutboxPublisher
from orama.orchestrator_controller.refusals import REFUSAL_STATUS, ClaimRefused
from orama.orchestrator_controller.service import ControllerService
from orama.orchestrator_controller.store import ControllerStore

from .doubles import ATTESTED, AUDIENCE, Grant, GrantTableVerifier, TransportDouble
from .harness import (
    WORKER_PRELUDE,
    finish_child,
    nobody_prefix as _nobody_prefix,
    reaping,
    require_file,
    stop_child,
    worker_env,
)
from .support import (
    ALL_TABLES,
    BASE_SHA,
    PAYLOAD_DIGEST,
    SOURCE_REF,
    START,
    FakeClock,
    declare,
    open_store,
    raw,
    table_snapshot,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
PACKAGE_DIR = Path(controller_package.__file__).parent
ALL_OPS = frozenset({"claim", "renew", "complete", "release", "fail"})
RACE_VOCABULARY = {"task.already_claimed", "task.version_conflict", "controller.busy"}
WORKERS = [f"worker-{index}" for index in range(10)]
# POSIX permission modes, effective uids and the ``nobody`` account do not exist on Windows.
posix_only = pytest.mark.skipif(os.name == "nt", reason="needs POSIX file modes, geteuid and the nobody account")


def _grants(*principals: str, tasks: frozenset[str] = frozenset({"task-1"})) -> GrantTableVerifier:
    """A grant table giving each principal every operation on ``tasks`` for an hour."""
    return GrantTableVerifier({
        principal: Grant(ALL_OPS, tasks, START + timedelta(hours=1), proof=f"proof-{principal}")
        for principal in principals
    })


def _service(store: ControllerStore, clock: FakeClock, verifier: GrantTableVerifier) -> ControllerService:
    """Compose a service with an accepting transport double and ``verifier``."""
    return ControllerService(store, audience=AUDIENCE, clock=clock, capability_verifier=verifier,
                             transport_verifier=TransportDouble())


@pytest.fixture
def clock() -> FakeClock:
    """A fresh controllable clock."""
    return FakeClock()


@pytest.fixture
def grants() -> GrantTableVerifier:
    """A grant table giving agent-a every operation on task-1 for an hour."""
    return _grants("agent-a")


def _body(principal: str, operation: str = "claim", **overrides) -> dict:
    """A raw request from ``principal`` carrying its own proof."""
    return raw(operation, principal=principal, capability_proof=f"proof-{principal}",
               idempotency_key=f"{operation}-{principal}", **overrides)


def _active_leases(store: ControllerStore) -> list[tuple]:
    """Return every active lease row."""
    return [row for row in store._read_all("leases") if row[7] == "active"]


# --- IC-11 and Part 3 item 5: ten-worker races ------------------------------------------------


def test_ten_worker_race_one_controller(tmp_path) -> None:
    """Ten threads against one controller: exactly one committed claim, losers in vocabulary."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants(*WORKERS))
    barrier = threading.Barrier(len(WORKERS))
    outcomes: dict[str, str] = {}

    def attempt(worker: str) -> None:
        """Claim after every worker is ready."""
        barrier.wait()
        try:
            outcomes[worker] = service.submit(_body(worker), transport=ATTESTED).task_state
        except ClaimRefused as refusal:
            outcomes[worker] = refusal.code
        except Exception as error:  # noqa: BLE001 - any other outcome must fail the test
            outcomes[worker] = f"error:{type(error).__name__}"

    threads = [threading.Thread(target=attempt, args=(w,)) for w in WORKERS]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert set(outcomes) == set(WORKERS)
    winners = [w for w, outcome in outcomes.items() if outcome == "claimed"]
    assert len(winners) == 1
    assert {o for w, o in outcomes.items() if w not in winners} <= RACE_VOCABULARY
    assert len(_active_leases(store)) == 1 and _active_leases(store)[0][2] == winners[0]
    assert store.task("task-1").version == 2
    store.close()


def test_ten_worker_race_separate_connections(tmp_path) -> None:
    """Ten connections to one database (a misdeployment): still one committed claim."""
    clock = FakeClock()
    stores = [open_store(tmp_path, clock) for _ in WORKERS]
    declare(stores[0])
    barrier = threading.Barrier(len(WORKERS))
    outcomes: dict[str, str] = {}

    def attempt(worker: str, store: ControllerStore) -> None:
        """Claim through this worker's own connection."""
        service = _service(store, clock, _grants(worker))
        barrier.wait()
        try:
            outcomes[worker] = service.submit(_body(worker), transport=ATTESTED).task_state
        except ClaimRefused as refusal:
            outcomes[worker] = refusal.code
        except Exception as error:  # noqa: BLE001 - any other outcome must fail the test
            outcomes[worker] = f"error:{type(error).__name__}"

    threads = [threading.Thread(target=attempt, args=pair) for pair in zip(WORKERS, stores)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert set(outcomes) == set(WORKERS)
    assert list(outcomes.values()).count("claimed") == 1
    assert {o for o in outcomes.values() if o != "claimed"} <= RACE_VOCABULARY
    assert len(_active_leases(stores[0])) == 1
    for store in stores:
        store.close()


_PROCESS_WORKER = WORKER_PRELUDE + textwrap.dedent(
    """
    import json, sys, time
    from datetime import UTC, datetime, timedelta
    from pathlib import Path
    from orama.orchestrator_controller.envelope import ClaimRequest
    from orama.orchestrator_controller.refusals import ClaimRefused
    from orama.orchestrator_controller.store import Admission, ControllerStore

    db, go, ready, worker = sys.argv[1:5]
    store = ControllerStore(db, clock=lambda: datetime.now(UTC), lease_ttl=timedelta(minutes=10))
    body = {"schema_version": "1", "operation": "claim", "task_id": "task-1", "principal": worker,
            "idempotency_key": "claim-" + worker, "expected_task_version": 1,
            "source_ref": "refs/heads/reviewed", "expected_base_sha": sys.argv[5]}
    request = ClaimRequest.from_mapping(body)
    harness.check_request_mode(request)
    Path(ready).touch()
    deadline = time.monotonic() + 30
    while not Path(go).exists() and time.monotonic() < deadline:
        time.sleep(0.001)
    try:
        outcome = store.apply_admitted(request, Admission(worker)).task_state
    except ClaimRefused as refusal:
        outcome = refusal.code
    print(json.dumps({"worker": worker, "outcome": outcome}))
    """
)


def test_ten_worker_race_isolated_processes(tmp_path) -> None:
    """Ten isolated processes race one database: one committed claim, outcomes in vocabulary."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    db = tmp_path / "state" / "controller.db"
    go = tmp_path / "go"
    procs = []
    children: list[subprocess.Popen] = []
    outcomes = []
    with reaping(children):
        for worker in WORKERS:
            ready = tmp_path / f"ready-{worker}"
            procs.append((ready, subprocess.Popen(
                [sys.executable, "-c", _PROCESS_WORKER, str(db), str(go), str(ready), worker, BASE_SHA],
                cwd=REPO_ROOT, env=worker_env(),
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )))
            children.append(procs[-1][1])
        for ready, proc in procs:
            require_file(ready, proc, timeout=60, what="race worker never became ready")
        go.touch()
        for _, proc in procs:
            out, err = proc.communicate(timeout=60)
            assert proc.returncode == 0, err
            outcomes.append(json.loads(out)["outcome"])
    assert len(outcomes) == len(WORKERS)
    assert outcomes.count("claimed") == 1
    assert set(outcomes) - {"claimed"} <= RACE_VOCABULARY
    assert len(_active_leases(store)) == 1
    store.close()


# --- IC-1, IC-26, IC-27 and section 10 isolation ----------------------------------------------


def _imports(path: Path) -> set[str]:
    """Every module imported anywhere in ``path``, including lazy imports."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    return names


def test_ic26_imports_are_stdlib_and_this_package_only() -> None:
    """IC-26: no PT, Phylax, Telos, Core or network import; one same-repository utility."""
    allowed_local = {"orama.graph.private_store"}
    for path in PACKAGE_DIR.glob("*.py"):
        for name in _imports(path):
            root = name.split(".")[0]
            assert (
                root in sys.stdlib_module_names
                or name.startswith("orama.orchestrator_controller")
                or name in allowed_local
            ), (path.name, name)


def test_section10_package_loads_without_v1_or_satellite_runtimes() -> None:
    """The controller imports and runs with no v1 runtime, Phylax, Telos or Core loaded."""
    code = (
        "import sys, orama.orchestrator_controller.service, orama.orchestrator_controller.expiry,"
        " orama.orchestrator_controller.outbox;"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in"
        " {'orchestrator', 'perpetua_tools', 'phylax', 'telos', 'perpetua_core', 'httpx', 'requests'});"
        "print(bad)"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True,
                         env={"PYTHONPATH": str(REPO_ROOT / "src")}, check=True)
    assert out.stdout.strip() == "[]"


def test_ic1_only_the_store_and_migrations_write_sql() -> None:
    """IC-1: inside the package, only the store and its migrations issue write statements."""
    writers = set()
    for path in PACKAGE_DIR.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                head = node.value.lstrip().upper()
                if head.startswith(("INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ")):
                    writers.add(path.name)
    assert writers == {"store.py", "migrations.py"}


SANCTIONED_ADAPTER = PACKAGE_DIR / "application.py"
CONTROLLER_INFRASTRUCTURE = frozenset({
    "__init__.py", "envelope.py", "refusals.py", "ports.py", "service.py", "store.py",
    "expiry.py", "outbox.py", "migrations.py",
})


def test_ic27_no_other_application_module_uses_the_controller_store() -> None:
    """IC-27: only the sanctioned adapter composes the controller; no other module touches it."""
    orama_root = PACKAGE_DIR.parent
    offenders = []
    for path in orama_root.rglob("*.py"):
        if path == SANCTIONED_ADAPTER:
            continue
        if path.parent == PACKAGE_DIR and path.name in CONTROLLER_INFRASTRUCTURE:
            continue
        found = {n for n in _imports(path) if n.startswith("orama.orchestrator_controller")}
        if found:
            offenders.append((path.relative_to(orama_root).as_posix(), sorted(found)))
    assert offenders == []


def test_ic27_application_adapter_has_no_store_sqlite_or_write_path() -> None:
    """IC-27: the adapter imports no store/SQLite/outbox/expiry and issues no writes."""
    path = SANCTIONED_ADAPTER
    assert path.is_file()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    imported_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_modules.update(alias.name for alias in node.names)
            imported_names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported_modules.add(node.module)
            imported_names.update(alias.asname or alias.name for alias in node.names)
    forbidden_modules = {
        "sqlite3",
        "orama.orchestrator_controller.store",
        "orama.orchestrator_controller.outbox",
        "orama.orchestrator_controller.expiry",
    }
    assert not (forbidden_modules & imported_modules)
    assert not {"ControllerStore", "OutboxPublisher", "ExpiryWorker"} & imported_names
    write_attributes = {"execute", "executemany", "executescript", "_db", "_connection"}
    writers: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            head = node.value.lstrip().upper()
            if head.startswith(("INSERT ", "UPDATE ", "DELETE ", "CREATE ", "ALTER ", "DROP ")):
                writers.add(node.value)
        if isinstance(node, ast.Attribute) and node.attr in write_attributes:
            writers.add(node.attr)
    assert writers == set()


class ReadOnlyTaskModel:
    """A read-only facade exposing task snapshots and no controller writes."""

    def __init__(self, store: ControllerStore) -> None:
        """Keep the store private behind the read-only ``task`` method."""
        self._store = store

    def task(self, task_id: str):
        """Return the read-only snapshot for ``task_id`` or ``None``."""
        return self._store.task(task_id)


def test_ic27_application_adapter_submits_through_service_and_renders_read_only(
    tmp_path, clock, grants,
) -> None:
    """IC-27: the adapter submits through ControllerService and renders without writing."""
    store = open_store(tmp_path, clock)
    declare(store)
    submissions: list[dict] = []

    class SpyService:
        """Record submissions while delegating to the real service."""

        def __init__(self, inner: ControllerService) -> None:
            self._inner = inner

        def submit(self, body, *, transport):
            """Delegate one submission and record the declaration."""
            submissions.append(body)
            return self._inner.submit(body, transport=transport)

    adapter = ApplicationAdapter(SpyService(_service(store, clock, grants)), ReadOnlyTaskModel(store))
    receipt = adapter.submit_job(_body("agent-a"), transport=ATTESTED)
    assert receipt.task_state == "claimed"
    assert len(submissions) == 1

    view = adapter.render_view("task-1")
    assert view is not None
    assert (view.task_id, view.state, view.version) == ("task-1", "claimed", 2)
    assert adapter.render_view("missing") is None

    before = table_snapshot(store, "tasks", "leases", "idempotency", "audit", "outbox")
    adapter.render_view("task-1")
    assert table_snapshot(store, "tasks", "leases", "idempotency", "audit", "outbox") == before
    assert len(submissions) == 1


def test_ic27_application_adapter_accepts_a_parsed_request(tmp_path, clock, grants) -> None:
    """IC-27: a parsed ClaimRequest can be submitted through the adapter without leakage."""
    store = open_store(tmp_path, clock)
    declare(store)
    adapter = ApplicationAdapter(_service(store, clock, grants), ReadOnlyTaskModel(store))
    receipt = adapter.submit_job(ClaimRequest.from_mapping(_body("agent-a")), ATTESTED)
    assert receipt.task_state == "claimed"
    assert adapter.render_view("task-1") is not None


def _evidence_validator(header, *, task_id, principal_id):
    """Stand in for an injected Core validator; return an immutable header (IC-29)."""
    return MappingProxyType(dict(header, task_id=task_id, principal_id=principal_id))


def test_ic27_adapter_resubmits_a_parsed_request_that_carries_a_header(
    tmp_path, clock, grants
) -> None:
    """IC-27/IC-29: a parsed request's validated header is evidence, not a body field."""
    store = open_store(tmp_path, clock)
    declare(store)
    adapter = ApplicationAdapter(_service(store, clock, grants), ReadOnlyTaskModel(store))
    parsed = ClaimRequest.from_mapping(
        _body("agent-a"), header={"envelope_id": "e-1"}, header_validator=_evidence_validator
    )
    assert parsed.claim_header is not None
    receipt = adapter.submit_job(parsed, ATTESTED)
    assert receipt.task_state == "claimed"


def test_ic27_adapter_forwards_an_explicit_header_to_the_service(tmp_path, clock, grants) -> None:
    """IC-27/IC-29: the adapter passes a header and validator through; no validator refuses."""
    store = open_store(tmp_path, clock)
    declare(store)
    adapter = ApplicationAdapter(_service(store, clock, grants), ReadOnlyTaskModel(store))
    with pytest.raises(ClaimRefused) as caught:
        adapter.submit_job(_body("agent-a"), ATTESTED, header={"envelope_id": "e-1"})
    assert caught.value.code == "header.missing_validator"
    receipt = adapter.submit_job(
        _body("agent-a"), ATTESTED, header={"envelope_id": "e-1"},
        header_validator=_evidence_validator,
    )
    assert receipt.task_state == "claimed"


def test_ic27_application_adapter_read_facade_has_no_write_path(tmp_path, clock, grants) -> None:
    """IC-27: the read facade exposes no mutation and rendering does not submit."""
    store = open_store(tmp_path, clock)
    declare(store)
    facade = ReadOnlyTaskModel(store)
    adapter = ApplicationAdapter(_service(store, clock, grants), facade)
    assert not any(
        name in dir(facade)
        for name in {"apply_admitted", "declare_task", "record_refusal", "mark_published",
                     "record_delivery_attempt", "acquire_maintenance", "recover_expired"}
    )
    adapter.submit_job(_body("agent-a"), transport=ATTESTED)
    before = table_snapshot(store, "tasks", "leases", "idempotency", "audit", "outbox")
    adapter.render_view("task-1")
    assert table_snapshot(store, "tasks", "leases", "idempotency", "audit", "outbox") == before


# --- IC-1 sole-writer OS permission isolation ------------------------------------------------


_SOLE_WRITER_CONTROLLER = WORKER_PRELUDE + textwrap.dedent(
    """
    import json, sys, time
    from datetime import UTC, datetime, timedelta
    from pathlib import Path

    from orama.orchestrator_controller.envelope import ClaimRequest
    from orama.orchestrator_controller.ports import (
        CapabilityDecision,
        CapabilityQuery,
        TransportAttestation,
        TransportDecision,
    )
    from orama.orchestrator_controller.service import ControllerService
    from orama.orchestrator_controller.store import ControllerStore

    db, ready, receipt_path, go = sys.argv[1:5]
    now = lambda: datetime.now(UTC)


    class Grants:
        '''Allow every claim for the asking principal.'''

        def verify(self, query: CapabilityQuery) -> CapabilityDecision:
            '''Return an allow decision for the asking principal.'''
            return CapabilityDecision(
                allowed=True,
                principal_id=query.principal_id,
                operations=frozenset({"claim"}),
                task_ids=frozenset({query.task_id}),
                audience=query.audience,
                expires_at=now() + timedelta(hours=1),
            )


    class Transport:
        '''Accept every transport attestation.'''

        def verify(self, attestation: TransportAttestation) -> TransportDecision:
            '''Return a verified decision.'''
            return TransportDecision(verified=True)


    store = ControllerStore(db, clock=now, lease_ttl=timedelta(minutes=10))
    store.declare_task(
        "task-1",
        source_ref="refs/heads/reviewed",
        expected_base_sha="0123456789abcdef0123456789abcdef01234567",
        payload_digest="f" * 64,
    )
    service = ControllerService(
        store, audience="audience-1", clock=now,
        capability_verifier=Grants(), transport_verifier=Transport(),
    )
    body = {
        "schema_version": "1",
        "operation": "claim",
        "task_id": "task-1",
        "principal": "agent-a",
        "idempotency_key": "claim-a",
        "expected_task_version": 1,
        "source_ref": "refs/heads/reviewed",
        "expected_base_sha": "0123456789abcdef0123456789abcdef01234567",
        "capability_proof": "proof-a",
    }
    harness.check_request_mode(ClaimRequest.from_mapping(body))
    receipt = service.submit(body, transport=TransportAttestation("channel"))
    Path(receipt_path).write_text(json.dumps({"task_state": receipt.task_state, "lease_id": receipt.lease_id}))
    Path(ready).touch()
    deadline = time.monotonic() + 60
    while not Path(go).exists():
        if time.monotonic() > deadline:
            sys.exit("parent never signalled go; exiting instead of waiting forever")
        time.sleep(0.01)
    store.close()
    """
)


_COMPETING_WRITER = textwrap.dedent(
    """
    import json, sqlite3, sys


    db = sys.argv[1]
    try:
        con = sqlite3.connect(db, timeout=2)
        con.execute(
            "INSERT INTO tasks (task_id, state, version, source_ref, expected_base_sha,"
            " payload_digest, effect_class, created_at, updated_at)"
            " VALUES ('evil-direct', 'pending', 1, 'refs/heads/reviewed',"
            " '0123456789abcdef0123456789abcdef01234567',"
            " 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',"
            " 'pure', 0, 0)"
        )
        con.commit()
        print(json.dumps({"ok": True}))
    except sqlite3.OperationalError as error:
        print(json.dumps({"ok": False, "error": str(error)}))
    """
)


def _untraversable_ancestors(path: Path) -> list[Path]:
    """Return ``path`` and its ancestors that other OS users cannot traverse (no o+x)."""
    return [p for p in (path, *path.parents) if not stat.S_IMODE(p.stat().st_mode) & 0o001]


@contextlib.contextmanager
def _nobody_workspace():
    """Yield a fresh 0711 directory under the shared temp root that other users can reach.

    ``/tmp`` is world-traversable on POSIX hosts; pytest's ``tmp_path`` and the macOS
    per-user ``TMPDIR`` are not. The directory and everything in it is removed afterwards.
    """
    root = Path("/tmp") if Path("/tmp").is_dir() else Path(tempfile.gettempdir())
    workspace = Path(tempfile.mkdtemp(prefix="ic1-sole-writer-", dir=root)).resolve()
    try:
        os.chmod(workspace, 0o711)
        yield workspace
    finally:
        shutil.rmtree(workspace)


def _run_as_nobody(code: str, *args: str) -> subprocess.CompletedProcess:
    """Run ``code`` as nobody through passwordless sudo."""
    return subprocess.run(
        [*_nobody_prefix(), sys.executable, "-c", code, *args],
        capture_output=True, text=True, timeout=30,
    )


@posix_only
def test_ic1_controller_store_is_private_mode_0600_in_0700_dir(tmp_path) -> None:
    """IC-1: the controller creates its database 0600 inside a 0700 directory."""
    store = open_store(tmp_path, FakeClock())
    database = tmp_path / "state" / "controller.db"
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert stat.S_IMODE(database.parent.stat().st_mode) == 0o700
    store.close()


@posix_only
def test_ic1_nobody_workspace_is_traversable_by_other_users(tmp_path) -> None:
    """IC-1: the cross-user test needs a workspace every ancestor of which others can traverse.

    pytest's ``tmp_path`` sits under 0700 per-user directories, so another OS user cannot
    reach it at all; a denial there would prove nothing about the store's own mode.
    """
    assert _untraversable_ancestors(tmp_path) != []
    with _nobody_workspace() as workspace:
        assert _untraversable_ancestors(workspace) == []
        assert stat.S_IMODE(workspace.stat().st_mode) == 0o711
    assert not workspace.exists()


@posix_only
def test_ic1_sole_writer_cross_principal_write_is_denied(tmp_path) -> None:
    """IC-1: nobody cannot write a controller-owned 0600 claim table while the controller holds it open.

    The competing process always runs as nobody. This proves OS file-permission isolation
    between the controller and that principal, not that every same-user process is
    prevented. The test skips when the test itself runs as root, when nobody is unavailable,
    or when the harness cannot drop privileges without passwordless sudo.
    """
    _nobody_prefix()
    with _nobody_workspace() as workspace:
        _assert_sole_writer_denial(workspace)


def _assert_sole_writer_denial(workspace: Path) -> None:
    """Run the positive control and the denial inside a workspace other users can reach."""
    assert _untraversable_ancestors(workspace) == [], "nobody cannot reach the workspace"
    open_dir = workspace / "open"
    open_store = ControllerStore(open_dir / "controller.db", clock=FakeClock(), lease_ttl=timedelta(seconds=30))
    declare(open_store)
    open_store.close()
    os.chmod(open_dir, 0o777)
    os.chmod(open_dir / "controller.db", 0o666)
    open_write = _run_as_nobody(_COMPETING_WRITER, str(open_dir / "controller.db"))
    assert open_write.returncode == 0, open_write.stderr
    assert json.loads(open_write.stdout)["ok"] is True, open_write.stdout

    base = workspace / "restricted"
    controller_db = base / "controller.db"
    ready = base / "ready"
    receipt_path = base / "receipt.json"
    go = base / "go"
    controller = subprocess.Popen(
        [sys.executable, "-c", _SOLE_WRITER_CONTROLLER,
         str(controller_db), str(ready), str(receipt_path), str(go)],
        cwd=REPO_ROOT, env=worker_env(),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    clean = False
    try:
        require_file(ready, controller, timeout=30, what="sole-writer controller never became ready")
        require_file(receipt_path, controller, timeout=0, what="sole-writer controller wrote no receipt")
        assert json.loads(receipt_path.read_text())["task_state"] == "claimed"
        assert stat.S_IMODE(controller_db.stat().st_mode) == 0o600
        os.chmod(base, 0o711)

        denied = _run_as_nobody(_COMPETING_WRITER, str(controller_db))
        assert denied.returncode == 0, denied.stderr
        refused = json.loads(denied.stdout)
        assert refused["ok"] is False
        assert ("OperationalError" in refused["error"] or "unable to open" in refused["error"]
                or "readonly" in refused["error"])

        con = sqlite3.connect(f"file:{controller_db}?mode=ro", uri=True)
        try:
            assert con.execute("SELECT state FROM tasks WHERE task_id = 'task-1'").fetchone() == ("claimed",)
            assert {row[0] for row in con.execute("SELECT task_id FROM tasks")} == {"task-1"}
            assert con.execute("SELECT COUNT(*) FROM leases").fetchone()[0] == 1
        finally:
            con.close()
        clean = True
    finally:
        with contextlib.suppress(OSError):
            go.touch()
        if clean:
            finish_child(controller, timeout=30, what="sole-writer controller")
        else:
            stop_child(controller)


# --- IC-2: observations never mutate ---------------------------------------------------------


@pytest.mark.parametrize("observation", [{"availability": "active"}, {"availability": "inactive"},
                                         {"heartbeat": "alive"}])
def test_ic2_observations_leave_every_record_unchanged(tmp_path, observation) -> None:
    """Section 10.1 IC-2: an envelope carrying an observation is refused and changes nothing."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants("agent-a"))
    claim = service.submit(_body("agent-a"), transport=ATTESTED)
    before = table_snapshot(store, "tasks", "leases", "idempotency", "outbox", "maintenance_owner")
    body = _body("agent-a", "renew", lease_id=claim.lease_id, lease_token=claim.lease_token,
                 expected_task_version=2, **observation)
    with pytest.raises(ClaimRefused) as caught:
        service.submit(body, transport=ATTESTED)
    assert caught.value.status == 400
    assert table_snapshot(store, "tasks", "leases", "idempotency", "outbox", "maintenance_owner") == before
    store.close()


# --- IC-9 (persistence part) and IC-12 ------------------------------------------------------


def test_lineage_is_persisted_when_present_and_never_inferred(tmp_path) -> None:
    """Supplied lineage reaches audit and outbox; absent lineage stays absent."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants("agent-a"))
    claim = service.submit(_body("agent-a"), transport=ATTESTED)
    service.submit(_body("agent-a", "release", lease_id=claim.lease_id, lease_token=claim.lease_token,
                         expected_task_version=2, lineage={"superseded_ref": "receipt-1"}),
                   transport=ATTESTED)
    audits = store._read_all("audit")
    assert audits[0][5] is None and json.loads(audits[1][5]) == {"superseded_ref": "receipt-1"}
    payloads = [json.loads(row[3]) for row in store._read_all("outbox")]
    assert "lineage" not in payloads[0] and payloads[1]["lineage"] == {"superseded_ref": "receipt-1"}
    store.close()


def test_ic12_claim_key_after_workflow_rerun_stays_in_claim_scope(tmp_path) -> None:
    """Section 10.1 IC-12: a rerun is a new declared task; the old key replays the old receipt."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    tables_before = {r[0] for r in store._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    service = _service(store, clock, _grants("agent-a", tasks=frozenset({"task-1", "task-1-rerun"})))
    first = service.submit(_body("agent-a"), transport=ATTESTED)
    service.submit(_body("agent-a", "complete", lease_id=first.lease_id, lease_token=first.lease_token,
                         expected_task_version=2), transport=ATTESTED)
    declare(store, "task-1-rerun")
    replay = service.submit(_body("agent-a"), transport=ATTESTED)
    assert replay.replayed and replay.task_id == "task-1" and replay.lease_id == first.lease_id
    assert store.task("task-1-rerun").state == "pending"
    tables_after = {r[0] for r in store._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert tables_after == tables_before and not any("workflow" in t for t in tables_after)
    store.close()


# --- IC-17 at the service level --------------------------------------------------------------


def test_ic17_restart_never_reissues_an_unexpired_lease(tmp_path) -> None:
    """Restart keeps the lease: another worker conflicts and the holder can still complete."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    verifier = _grants("agent-a", "agent-b")
    claim = _service(store, clock, verifier).submit(_body("agent-a"), transport=ATTESTED)
    store.close()
    reopened = open_store(tmp_path, clock)
    service = _service(reopened, clock, verifier)
    with pytest.raises(ClaimRefused) as caught:
        service.submit(_body("agent-b"), transport=ATTESTED)
    assert caught.value.code == "task.already_claimed"
    done = service.submit(_body("agent-a", "complete", lease_id=claim.lease_id,
                                lease_token=claim.lease_token, expected_task_version=2), transport=ATTESTED)
    assert done.task_state == "completed"
    reopened.close()


# --- isolated-worker end-to-end flows (doc 68 section 9 step 6) -------------------------------


class IsolatedWorker:
    """A remote worker double: it holds only receipts, never a database path (section 8)."""

    def __init__(self, service: ControllerService, principal: str, checkout_base: str) -> None:
        """Bind the worker to the service API, its identity and its verified checkout base."""
        self.service = service
        self.principal = principal
        self.checkout_base = checkout_base

    def run(self, *, drop_first_response: bool = False) -> str:
        """Claim, prove the base locally, then complete or fail; return the final task state."""
        claim_body = _body(self.principal)
        if drop_first_response:
            self.service.submit(claim_body, transport=ATTESTED)  # response lost in transit
        claim = self.service.submit(claim_body, transport=ATTESTED)
        lease = {"lease_id": claim.lease_id, "lease_token": claim.lease_token,
                 "expected_task_version": claim.task_version}
        if self.checkout_base != BASE_SHA:
            outcome = self.service.submit(_body(self.principal, "fail", failure_class="source_mismatch",
                                                **lease), transport=ATTESTED)
        else:
            outcome = self.service.submit(_body(self.principal, "complete", **lease), transport=ATTESTED)
        return outcome.task_state


_GIT_ENV = {
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "worker", "GIT_AUTHOR_EMAIL": "worker@example.invalid",
    "GIT_COMMITTER_NAME": "worker", "GIT_COMMITTER_EMAIL": "worker@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+0000", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+0000",
}


def _git(cwd: Path, *args: str) -> str:
    """Run git in ``cwd`` with user and system config ignored; return stripped stdout."""
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,
                          env={**os.environ, **_GIT_ENV}).stdout.strip()


def _scratch_repository(tmp_path: Path) -> tuple[Path, str, str]:
    """Create a two-commit repository; return its path and both commit SHAs."""
    repo = tmp_path / "source-repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "file.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "file.txt")
    _git(repo, "commit", "-q", "-m", "one")
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "file.txt").write_text("two\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "two")
    return repo, first, _git(repo, "rev-parse", "HEAD")


class FreshWorktreeWorker:
    """An IC-19 worker: claims, proves the declared base in a fresh worktree, then edits."""

    def __init__(self, service: ControllerService, principal: str, repo: Path, *,
                 checkout: str, expected_base_sha: str) -> None:
        """Bind the worker to the service API, its identity, a repository and a commit."""
        self.service = service
        self.principal = principal
        self.repo = repo
        self.checkout = checkout
        self.expected_base_sha = expected_base_sha

    def run(self, worktree: Path) -> str:
        """Return the final task state; edit only after ``rev-parse HEAD`` matches."""
        claim = self.service.submit(_body(self.principal, expected_base_sha=self.expected_base_sha),
                                    transport=ATTESTED)
        lease = {"lease_id": claim.lease_id, "lease_token": claim.lease_token,
                 "expected_task_version": claim.task_version,
                 "expected_base_sha": self.expected_base_sha}
        _git(self.repo, "worktree", "add", "-q", "--detach", str(worktree), self.checkout)
        if _git(worktree, "rev-parse", "HEAD") != self.expected_base_sha:
            outcome = self.service.submit(
                _body(self.principal, "fail", failure_class="source_mismatch", **lease),
                transport=ATTESTED)
            return outcome.task_state
        (worktree / "file.txt").write_text("edited\n", encoding="utf-8")
        outcome = self.service.submit(_body(self.principal, "complete", **lease), transport=ATTESTED)
        return outcome.task_state


def test_isolated_worker_completes_with_a_verified_base(tmp_path) -> None:
    """Happy path: receipt-driven claim and completion, two redacted events published."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants("agent-a"))
    assert IsolatedWorker(service, "agent-a", BASE_SHA).run() == "completed"
    events = []
    OutboxPublisher(store, type("Sink", (), {"publish": lambda self, e: events.append(e)})()).publish_pending()
    assert [e.kind for e in events] == ["claim.claimed", "claim.completed"]
    store.close()


def test_isolated_worker_source_mismatch_fails_closed(tmp_path) -> None:
    """A worker whose checkout base differs records a classified failure, not a completion."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants("agent-a"))
    assert IsolatedWorker(service, "agent-a", "1" * 40).run() == "failed"
    assert store.task("task-1").failure_class == "source_mismatch"
    store.close()


def _declare_at(store: ControllerStore, base_sha: str) -> None:
    """Declare task-1 at a real commit of the scratch repository."""
    store.declare_task("task-1", source_ref=SOURCE_REF, expected_base_sha=base_sha,
                       payload_digest=PAYLOAD_DIGEST, effect_class="pure")


def test_ic19_worker_proves_the_base_in_a_fresh_worktree_before_editing(tmp_path) -> None:
    """IC-19: the worker checks ``git rev-parse HEAD`` in a fresh worktree, then edits."""
    repo, first, _second = _scratch_repository(tmp_path)
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    _declare_at(store, first)
    worker = FreshWorktreeWorker(_service(store, clock, _grants("agent-a")), "agent-a",
                                 repo, checkout=first, expected_base_sha=first)
    assert worker.run(tmp_path / "worktree") == "completed"
    assert (tmp_path / "worktree" / "file.txt").read_text(encoding="utf-8") == "edited\n"
    store.close()


def test_ic19_worker_refuses_to_edit_a_worktree_at_another_base(tmp_path) -> None:
    """IC-19: a fresh worktree at a different commit fails closed and is never edited."""
    repo, first, second = _scratch_repository(tmp_path)
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    _declare_at(store, first)
    worker = FreshWorktreeWorker(_service(store, clock, _grants("agent-a")), "agent-a",
                                 repo, checkout=second, expected_base_sha=first)
    assert worker.run(tmp_path / "worktree") == "failed"
    assert store.task("task-1").failure_class == "source_mismatch"
    assert _git(tmp_path / "worktree", "status", "--porcelain") == ""
    store.close()


def test_isolated_worker_timeout_after_dispatch_retries_by_replay(tmp_path) -> None:
    """A lost claim response is retried with the same key: one lease, same token."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store)
    service = _service(store, clock, _grants("agent-a"))
    assert IsolatedWorker(service, "agent-a", BASE_SHA).run(drop_first_response=True) == "completed"
    assert len(store._read_all("leases")) == 1
    store.close()


def test_isolated_worker_lost_connectivity_is_decided_by_expiry(tmp_path) -> None:
    """Section 8 rule 4: a silent worker causes no transition until the controller expires it."""
    clock = FakeClock()
    store = open_store(tmp_path, clock)
    declare(store, effect_class="external")
    service = _service(store, clock, _grants("agent-a"))
    claim = service.submit(_body("agent-a"), transport=ATTESTED)
    clock.now = claim.lease_expires_at - timedelta(microseconds=1)
    assert store.task("task-1").state == "claimed"
    clock.now = claim.lease_expires_at
    epoch = store.acquire_maintenance("sweeper-1", ttl=timedelta(seconds=60))
    store.recover_expired("sweeper-1", epoch, limit=10, owner_ttl=timedelta(seconds=60))
    assert store.task("task-1").state == "reconcile"
    store.close()


# --- IC-24 vocabulary is closed ---------------------------------------------------------------


def test_ic24_vocabulary_is_closed_and_has_no_success_code() -> None:
    """Every refusal is a 4xx or 503 and none is a generic success."""
    assert all(status in {400, 401, 403, 404, 409, 503} for status in REFUSAL_STATUS.values())
    with pytest.raises(ValueError):
        ClaimRefused("ok")


def test_every_table_is_accounted_for(tmp_path) -> None:
    """The schema holds exactly the contract's tables, so nothing else can carry claim state."""
    store = open_store(tmp_path, FakeClock())
    names = {r[0] for r in store._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert names - {"sqlite_sequence"} == set(ALL_TABLES) | {"controller_meta", "schema_migrations", "replay_tokens"}
    store.close()
