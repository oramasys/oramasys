"""Shared test-only helpers: IC-29 header attachment and bounded, reaped child processes.

Everything here is stdlib-only at import time so it can be loaded by file path inside a
fresh worker interpreter (``WORKER_PRELUDE``) as well as by ``conftest.py``. Core is imported
lazily and only when ``C3C_HEADER_ATTACHED=1``; the controller package never imports Core.
"""
from __future__ import annotations

import contextlib
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

HEADER_ENV = "C3C_HEADER_ATTACHED"
HARNESS_ENV = "C3C_HARNESS_PATH"
REPO_ROOT = Path(__file__).resolve().parents[3]
_CREATED_AT = "2026-11-06T00:00:00Z"
_EXPIRES_AT = "2027-01-01T00:00:00Z"
_COUNTER = itertools.count(1)


class HeaderValidatorUnavailable(RuntimeError):
    """Header mode is on but the Core claim-header validator cannot be imported."""


def header_mode() -> bool:
    """Return whether every request must carry a Core-validated claim header."""
    return os.environ.get(HEADER_ENV) == "1"


def core_source() -> str | None:
    """Return the Core source root holding the claim-header validator, if present.

    ``C3C_CORE_SRC`` names a Core checkout's ``src`` directory. Without it, an importable
    ``perpetua_core`` package is used when it ships ``agent_envelope.py``.
    """
    import importlib.util

    configured = os.environ.get("C3C_CORE_SRC")
    if configured:
        roots = [Path(configured)]
    else:
        spec = importlib.util.find_spec("perpetua_core")
        origin = spec.origin if spec is not None else None
        roots = [Path(origin).parent.parent] if origin else []
    for root in roots:
        if (root / "perpetua_core" / "agent_envelope.py").is_file():
            return str(root)
    return None


def _signed(header: dict[str, Any]) -> dict[str, Any]:
    """Attach the Doc 69 wire digest over the complete header minus ``digest``."""
    covered = {key: value for key, value in header.items() if key != "digest"}
    header["digest"] = hashlib.sha256(
        json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()
    return header


def build_header(task_id: str, principal_id: str, allowlist_digest: str) -> dict[str, Any]:
    """Build a valid, lineage-free header bound to one claim's task and principal."""
    return _signed({
        "envelope_id": f"ic29-{os.getpid()}-{next(_COUNTER):04d}",
        "envelope_schema_version": "1",
        "envelope_kind": "claim",
        "created_at": _CREATED_AT,
        "expires_at": _EXPIRES_AT,
        "privacy_tier": "internal_only",
        "content_class": None,
        "author": {"agent_id": "author-1", "model": "model-1", "availability": "unknown"},
        "actor": {"agent_id": "author-1", "instance_id": "instance-1",
                  "identity_verified": False, "principal_id": principal_id},
        "redaction": {"applied": False, "policy_version": None, "fields_dropped": [],
                      "allowlist_digest": allowlist_digest},
        "correlation": {"trace_id": None, "span_id": None, "run_id": None,
                        "task_id": task_id, "round_ref": None},
        "lineage": None, "takeover": None, "superseded_ref": None, "round_ref": None,
        "supersedes_round_ref": None, "out_of_scope_refs": [], "stop_condition_detail_refs": [],
        "pr_url": None, "monitorability": None,
    })


def attach_headers() -> Callable[[], None]:
    """Attach a Core-validated header to every request; return an undo callable.

    ``ControllerService.submit`` is given the header as an argument, so it is validated where
    the service validates it, after the transport. A direct ``ClaimRequest.from_mapping`` call
    attaches it while parsing.

    Raises ``HeaderValidatorUnavailable`` when the Core validator cannot be imported, so a
    worker can never silently run headerless in header mode.
    """
    try:
        from perpetua_core.agent_envelope import (
            CLAIM_HEADER_ALLOWLIST_DIGEST,
            validate_claim_header,
        )
    except Exception as error:  # noqa: BLE001 - reported as one clear failure
        raise HeaderValidatorUnavailable(f"IC-29: Core claim-header validator is unavailable: {error}") from error

    from orama.orchestrator_controller.envelope import ClaimRequest
    from orama.orchestrator_controller.service import ControllerService

    original = ClaimRequest.__dict__["from_mapping"]
    original_submit = ControllerService.submit
    submitting = threading.local()

    def fresh(body: object, header: object, header_validator: object) -> tuple[Any, Any]:
        """Return a new header and the Core validator unless the caller supplied its own."""
        if header is None and header_validator is None and isinstance(body, Mapping) \
                and isinstance(body.get("task_id"), str) and isinstance(body.get("principal"), str):
            return (build_header(body["task_id"], body["principal"], CLAIM_HEADER_ALLOWLIST_DIGEST),
                    validate_claim_header)
        return header, header_validator

    def attached(cls: type, body: Mapping[str, object], *, header: object = None,
                 header_validator: object = None) -> Any:
        """Attach a header while parsing, except inside ``submit``, which does it later."""
        if not getattr(submitting, "active", False):
            header, header_validator = fresh(body, header, header_validator)
        return original.__func__(cls, body, header=header, header_validator=header_validator)

    def submit(self: Any, body: Mapping[str, object], *, transport: Any, header: Any = None,
               header_validator: Any = None) -> Any:
        """Pass a header to the real ``submit`` and let the service decide when to check it."""
        header, header_validator = fresh(body, header, header_validator)
        submitting.active = True
        try:
            return original_submit(self, body, transport=transport, header=header,
                                   header_validator=header_validator)
        finally:
            submitting.active = False

    ClaimRequest.from_mapping = classmethod(attached)  # type: ignore[method-assign,assignment]
    ControllerService.submit = submit  # type: ignore[method-assign]

    def undo() -> None:
        """Restore both original methods."""
        ClaimRequest.from_mapping = original  # type: ignore[method-assign,assignment]
        ControllerService.submit = original_submit  # type: ignore[method-assign]

    return undo


def check_request_mode(request: Any) -> None:
    """Assert a parsed request matches the mode: validated header in header mode, none otherwise.

    Default mode additionally proves the worker never imported Core.
    """
    header = getattr(request, "claim_header", None)
    if header_mode():
        if header is None or header.get("envelope_kind") != "claim":
            raise AssertionError("IC-29: worker request carried no validated claim header")
    else:
        if header is not None:
            raise AssertionError("default mode: worker request unexpectedly carried a header")
        if "perpetua_core" in sys.modules:
            raise AssertionError("default mode: worker imported Core")


def attach_in_worker() -> None:
    """Worker entry: in header mode attach the validator (failing loudly); otherwise do nothing."""
    if header_mode():
        attach_headers()


def worker_env() -> dict[str, str]:
    """Return the environment for a fresh worker interpreter.

    Default mode: only the repository ``src`` on ``PYTHONPATH``. Header mode: also the mode
    flag and the Core source path; an unresolvable Core source is a failure, not a downgrade.
    Windows also needs ``SYSTEMROOT``: without it Winsock cannot load and importing Core fails.
    """
    paths = [str(REPO_ROOT / "src")]
    env = {HARNESS_ENV: str(Path(__file__).resolve())}
    if "SYSTEMROOT" in os.environ:
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    if header_mode():
        core = core_source()
        if core is None:
            raise HeaderValidatorUnavailable("IC-29: header mode needs Core; set C3C_CORE_SRC")
        paths.insert(0, core)
        env[HEADER_ENV] = "1"
        env["C3C_CORE_SRC"] = core
    env["PYTHONPATH"] = os.pathsep.join(paths)
    return env


# Prepend to a worker script: loads this module by path and attaches headers in header mode.
WORKER_PRELUDE = textwrap.dedent(
    """
    import importlib.util as _ilu, os as _os
    _spec = _ilu.spec_from_file_location("c3c_harness", _os.environ["C3C_HARNESS_PATH"])
    harness = _ilu.module_from_spec(_spec)
    _spec.loader.exec_module(harness)
    harness.attach_in_worker()
    """
)


def stop_child(proc: subprocess.Popen, *, grace: float = 5.0) -> str:
    """Stop and reap ``proc`` if it is running; return whatever it wrote to stderr.

    Reading a pipe of a live child never reaches EOF, so the child is terminated (then
    killed) and reaped first, and the output is collected through ``communicate``.
    """
    if proc.poll() is None:
        proc.terminate()
        try:
            _, err = proc.communicate(timeout=grace)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
    else:
        try:
            _, err = proc.communicate()
        except ValueError:  # pipes already drained and closed by an earlier communicate()
            err = ""
    return err or ""


@contextlib.contextmanager
def reaping(procs: Iterable[subprocess.Popen]) -> Iterator[None]:
    """Guarantee every child in ``procs`` is stopped and reaped when the block exits.

    ``procs`` is read at exit, so children appended inside the block are covered too.
    """
    try:
        yield
    finally:
        for proc in list(procs):
            with contextlib.suppress(Exception):
                stop_child(proc)


def require_file(path: Path, proc: subprocess.Popen, *, timeout: float, what: str) -> None:
    """Wait for ``path``; on timeout or early exit stop the child first, then fail with its stderr."""
    deadline = time.monotonic() + timeout
    while not path.exists() and proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.01)
    if path.exists():
        return
    state = "exited early" if proc.poll() is not None else "timed out"
    code = proc.poll()
    err = stop_child(proc)
    raise AssertionError(f"{what}: child {state} (returncode={code}) before creating {path.name}; stderr:\n{err}")


def finish_child(proc: subprocess.Popen, *, timeout: float, what: str) -> None:
    """Wait for a clean exit; on timeout stop and reap the child, then fail with its stderr."""
    try:
        _, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        err = stop_child(proc)
        raise AssertionError(f"{what}: child did not exit within {timeout}s; stderr:\n{err}") from None
    if proc.returncode != 0:
        raise AssertionError(f"{what}: child exited {proc.returncode}; stderr:\n{err}")


def nobody_prefix() -> list[str]:
    """Return the command prefix that runs a child as nobody, skipping when unavailable."""
    import pytest  # lazy: workers load this module without pytest

    if os.name == "nt":
        pytest.skip("sole-writer isolation needs POSIX users")
    if os.geteuid() == 0:
        pytest.skip("sole-writer isolation skips when the test itself runs as root")
    sudo = shutil.which("sudo")
    if sudo is None:
        pytest.skip("cannot drop to nobody: sudo is not installed")
    import pwd  # POSIX only; imported here so the module imports on Windows

    try:
        pwd.getpwnam("nobody")
    except KeyError:
        pytest.skip("nobody account is unavailable")
    try:
        probe = subprocess.run([sudo, "-n", "-u", "nobody", "true"], capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        pytest.skip("cannot drop to nobody: the sudo probe failed or timed out")
    if probe.returncode != 0:
        pytest.skip("cannot drop to nobody without passwordless sudo")
    return [sudo, "-n", "-u", "nobody"]
