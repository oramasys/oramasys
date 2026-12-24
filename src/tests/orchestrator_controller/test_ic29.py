"""IC-29: prove the controller accepts a validated Doc 69 claim header on every request.

The runner executes the entire controller suite in a subprocess with
``C3C_HEADER_ATTACHED=1``; the conftest hook then supplies a Core-validated header for
every request that does not explicitly pass one. The controller package itself must not
import Core (IC-26); the validator is injected as a callable.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from . import harness
from .harness import core_source, header_mode

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
CONTROLLER_PACKAGE = REPO_ROOT / "src" / "orama" / "orchestrator_controller"


def _core_source_or_skip() -> str:
    """Return the Core source root, or skip; ``C3C_REQUIRE_IC29=1`` turns the skip into a failure."""
    core_src = core_source()
    if core_src is not None:
        return core_src
    reason = "IC-29: Core validator unavailable; set C3C_CORE_SRC or install it on PYTHONPATH"
    if os.environ.get("C3C_REQUIRE_IC29") == "1":
        pytest.fail(reason + " (C3C_REQUIRE_IC29=1)")
    pytest.skip(reason)


def _controller_imports_core() -> list[str]:
    """Return controller-package files that mention the Core runtime (IC-26)."""
    violations = []
    for path in CONTROLLER_PACKAGE.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "perpetua_core" in text or "from perpetua" in text:
            violations.append(path.name)
    return violations


def test_header_hook_mode_is_consistent() -> None:
    """The attachment hook is opt-in: no header by default, a validated header when enabled."""
    from orama.orchestrator_controller.envelope import ClaimRequest

    from .support import raw

    parsed = ClaimRequest.from_mapping(raw())
    if header_mode():
        assert parsed.claim_header is not None
    else:
        assert parsed.claim_header is None


def test_controller_package_does_not_import_core() -> None:
    """IC-26: the controller package has no Core import; validation is injected."""
    assert _controller_imports_core() == []


def test_required_ic29_fails_instead_of_skipping_without_core(monkeypatch, tmp_path) -> None:
    """With C3C_REQUIRE_IC29=1 a missing Core validator is a failure, never a skip."""
    monkeypatch.setenv("C3C_CORE_SRC", str(tmp_path / "no-core"))
    monkeypatch.setenv("C3C_REQUIRE_IC29", "1")
    with pytest.raises(pytest.fail.Exception):
        _core_source_or_skip()
    monkeypatch.delenv("C3C_REQUIRE_IC29")
    with pytest.raises(pytest.skip.Exception):
        _core_source_or_skip()


def test_ic29_full_suite_with_valid_header() -> None:
    """Run every controller test with a Core-validated header on each request."""
    if os.environ.get("C3C_IC29_CHILD") == "1":
        pytest.skip("IC-29 child process: the runner must not be re-entered")
    if os.environ.get("C3C_HEADER_ATTACHED") == "1":
        return
    core_src = _core_source_or_skip()

    env = os.environ.copy()
    env["C3C_HEADER_ATTACHED"] = "1"
    env["C3C_IC29_CHILD"] = "1"
    repo_src = str(REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (core_src, repo_src, existing) if part
    )
    result = subprocess.run(
        [sys.executable, "-m", "pytest", str(TESTS_DIR), "-q", "-p", "no:cacheprovider"],
        cwd=REPO_ROOT,
        env=env,
        check=False,
        text=True,
        capture_output=True,
    )
    assert result.returncode == 0, (
        "IC-29: header-attached controller suite failed\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
    assert " passed" in result.stdout, (
        "IC-29: header-attached child reported no passing tests\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )


# --- workers and process helpers (harness.py) ------------------------------------------------

_REQUEST_WORKER = harness.WORKER_PRELUDE + (
    "from orama.orchestrator_controller.envelope import ClaimRequest\n"
    "import json\n"
    "body = {'schema_version': '1', 'operation': 'claim', 'task_id': 'task-1', 'principal': 'agent-a',\n"
    "        'idempotency_key': 'k', 'expected_task_version': 1, 'source_ref': 'refs/heads/reviewed',\n"
    "        'expected_base_sha': '0123456789abcdef0123456789abcdef01234567'}\n"
    "request = ClaimRequest.from_mapping(body)\n"
    "harness.check_request_mode(request)\n"
    "print(json.dumps({'header': request.claim_header is not None}))\n"
)


_STUB_VALIDATOR = '''"""Stand-in for the Core claim-header validator."""
from types import MappingProxyType

CLAIM_HEADER_ALLOWLIST_DIGEST = "0" * 64
CALLS = []


def validate_claim_header(header, *, task_id, principal_id):
    """Accept a header bound to the request's task and principal."""
    CALLS.append(task_id)
    if header["correlation"]["task_id"] != task_id or header["actor"]["principal_id"] != principal_id:
        raise ValueError("header is bound to another request")
    return MappingProxyType(header)
'''


@pytest.fixture
def stub_core(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Enable header mode against a stand-in Core source root and return that root.

    These tests check the harness, not Core, so they must run in every environment. Skipping
    them where the pinned Core has no validator would exceed the skip allowance of the
    compatibility oracle cells. The real validator is exercised by the IC-29 runner.
    """
    package = tmp_path / "stub-core" / "perpetua_core"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "agent_envelope.py").write_text(_STUB_VALIDATOR, encoding="utf-8")
    monkeypatch.setenv(harness.HEADER_ENV, "1")
    monkeypatch.setenv("C3C_CORE_SRC", str(package.parent))
    return str(package.parent)


_SUBMIT_WORKER = harness.WORKER_PRELUDE + (
    "import json, pathlib, tempfile\n"
    "from datetime import UTC, datetime\n"
    "from perpetua_core.agent_envelope import CALLS\n"
    "from orama.orchestrator_controller.ports import TransportAttestation, TransportDecision\n"
    "from orama.orchestrator_controller.refusals import ClaimRefused\n"
    "from orama.orchestrator_controller.service import ControllerService\n"
    "from orama.orchestrator_controller.store import ControllerStore\n"
    "class Transport:\n"
    "    def verify(self, attestation):\n"
    "        return TransportDecision(verified=True)\n"
    "clock = lambda: datetime.now(UTC)\n"
    "scratch = tempfile.TemporaryDirectory()\n"
    "store = ControllerStore(pathlib.Path(scratch.name) / 'state' / 'c.db', clock=clock)\n"
    "service = ControllerService(store, audience='controller-1', clock=clock, transport_verifier=Transport())\n"
    "body = {'schema_version': '1', 'operation': 'claim', 'task_id': 'task-1', 'principal': 'agent-a',\n"
    "        'idempotency_key': 'k', 'expected_task_version': 1, 'source_ref': 'refs/heads/reviewed',\n"
    "        'expected_base_sha': '0123456789abcdef0123456789abcdef01234567'}\n"
    "seen = []\n"
    "for transport in (None, TransportAttestation('peer-1', 'evidence')):\n"
    "    try:\n"
    "        service.submit(body, transport=transport)\n"
    "    except ClaimRefused as refusal:\n"
    "        seen.append([refusal.code, len(CALLS)])\n"
    "store.close()\n"
    "print(json.dumps(seen))\n"
)


def _run_worker(script: str, env: dict[str, str]) -> subprocess.CompletedProcess:
    """Run a worker script in a fresh interpreter with exactly ``env``."""
    return subprocess.run([sys.executable, "-c", script], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=60, check=False)


def test_worker_without_header_mode_runs_headerless_and_never_imports_core(monkeypatch) -> None:
    """Default mode: the worker's request has no header and Core is not imported."""
    monkeypatch.delenv(harness.HEADER_ENV, raising=False)
    env = harness.worker_env()
    assert harness.HEADER_ENV not in env
    result = _run_worker(_REQUEST_WORKER, env)
    assert result.returncode == 0, result.stderr
    assert '"header": false' in result.stdout


def test_worker_in_header_mode_carries_a_validated_header(stub_core: str) -> None:
    """Header mode: the worker attaches the shared hook and its parsed request has a header."""
    env = harness.worker_env()
    assert env[harness.HEADER_ENV] == "1" and stub_core in env["PYTHONPATH"]
    result = _run_worker(_REQUEST_WORKER, env)
    assert result.returncode == 0, result.stderr
    assert '"header": true' in result.stdout


@pytest.mark.usefixtures("stub_core")
def test_header_mode_submits_through_the_real_check_order() -> None:
    """Header mode hands the header to ``submit``, so the transport is still verified first."""
    result = _run_worker(_SUBMIT_WORKER, harness.worker_env())
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == [["transport.unverified", 0], ["capability.missing", 1]]


@pytest.mark.usefixtures("stub_core")
def test_worker_that_skips_the_attach_fails_loudly_in_header_mode() -> None:
    """The worker assertion bites: a worker that drops the header attach fails in header mode."""
    broken = _REQUEST_WORKER.replace("harness.attach_in_worker()", "pass", 1)
    assert broken != _REQUEST_WORKER
    result = _run_worker(broken, harness.worker_env())
    assert result.returncode != 0
    assert "no validated claim header" in result.stderr


def test_unavailable_validator_in_a_header_mode_worker_is_a_failure(monkeypatch, tmp_path) -> None:
    """Header mode never silently downgrades: no Core on the worker's path is a hard failure."""
    monkeypatch.setenv(harness.HEADER_ENV, "1")
    monkeypatch.setenv("C3C_CORE_SRC", str(tmp_path / "no-core"))
    with pytest.raises(harness.HeaderValidatorUnavailable):
        harness.worker_env()
    # Shadow any installed Core with one that ships no validator, so the outcome does not
    # depend on which Core version the environment happens to provide.
    shadow = tmp_path / "core-without-validator" / "perpetua_core"
    shadow.mkdir(parents=True)
    (shadow / "__init__.py").write_text("", encoding="utf-8")
    env = {harness.HARNESS_ENV: str(Path(harness.__file__).resolve()), harness.HEADER_ENV: "1",
           "PYTHONPATH": os.pathsep.join((str(shadow.parent), str(REPO_ROOT / "src")))}
    result = _run_worker(_REQUEST_WORKER, env)
    assert result.returncode != 0
    assert "HeaderValidatorUnavailable" in result.stderr


_SILENT_CHILD = (
    "import sys, time\nsys.stderr.write('boot banner\\n'); sys.stderr.flush()\ntime.sleep(600)\n"
)


def _spawn(code: str) -> subprocess.Popen:
    """Start a child that writes to piped stdout and stderr."""
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def test_require_file_stops_and_reaps_a_child_that_never_signals_ready(tmp_path) -> None:
    """A silent live child times out quickly, is reaped, and its stderr is reported (no pipe hang)."""
    child = _spawn(_SILENT_CHILD)
    started = time.monotonic()
    with pytest.raises(AssertionError, match="timed out") as caught:
        harness.require_file(tmp_path / "ready", child, timeout=1.0, what="probe")
    assert time.monotonic() - started < 30
    assert child.poll() is not None, "the child must be reaped, not orphaned"
    assert "boot banner" in str(caught.value)


def test_require_file_reports_a_child_that_exits_early(tmp_path) -> None:
    """A child that dies before signalling is reported at once with its returncode and stderr."""
    child = _spawn("import sys; sys.stderr.write('crashed early'); sys.exit(7)")
    with pytest.raises(AssertionError, match=r"exited early \(returncode=7\)") as caught:
        harness.require_file(tmp_path / "ready", child, timeout=30, what="probe")
    assert "crashed early" in str(caught.value)


def test_finish_child_times_out_reaps_and_reports(tmp_path) -> None:
    """A child that never exits is stopped, reaped and reported rather than waited on forever."""
    child = _spawn(_SILENT_CHILD)
    with pytest.raises(AssertionError, match="did not exit") as caught:
        harness.finish_child(child, timeout=1.0, what="probe")
    assert child.poll() is not None
    assert "boot banner" in str(caught.value)


def test_reaping_stops_children_on_error() -> None:
    """Children started inside the block are stopped even when the block raises."""
    children: list[subprocess.Popen] = []
    with pytest.raises(RuntimeError), harness.reaping(children):
        children.append(_spawn(_SILENT_CHILD))
        raise RuntimeError("boom")
    assert children[0].poll() is not None


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX users")
def test_nobody_prefix_skips_when_sudo_is_missing(monkeypatch, tmp_path) -> None:
    """A non-root host without sudo skips instead of raising FileNotFoundError."""
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(pytest.skip.Exception, match="sudo is not installed"):
        harness.nobody_prefix()


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX users")
def test_nobody_prefix_probe_is_bounded_by_a_timeout(monkeypatch) -> None:
    """The sudo probe passes a timeout, and a hung probe skips instead of hanging the suite."""
    import pwd

    seen: dict[str, object] = {}

    def hung(command, **kwargs):
        """Record the probe's keyword arguments, then behave as if sudo hung."""
        seen.update(kwargs)
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 0))

    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(harness.shutil, "which", lambda name: "/synthetic/bin/sudo")
    monkeypatch.setattr(pwd, "getpwnam", lambda name: object())
    monkeypatch.setattr(subprocess, "run", hung)
    with pytest.raises(pytest.skip.Exception, match="timed out"):
        harness.nobody_prefix()
    assert isinstance(seen.get("timeout"), (int, float)) and seen["timeout"] > 0
