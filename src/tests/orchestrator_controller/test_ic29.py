"""IC-29: prove the controller accepts a validated Doc 69 claim header on every request.

The runner executes the entire controller suite in a subprocess with
``C3C_HEADER_ATTACHED=1``; the conftest hook then supplies a Core-validated header for
every request that does not explicitly pass one. The controller package itself must not
import Core (IC-26); the validator is injected as a callable.
"""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
CONTROLLER_PACKAGE = REPO_ROOT / "src" / "orama" / "orchestrator_controller"


def _core_source() -> str | None:
    """Return the Core source root holding the claim-header validator, if present.

    ``C3C_CORE_SRC`` names a Core checkout's ``src`` directory. Without it, an importable
    ``perpetua_core`` package is used when it ships ``agent_envelope.py``.
    """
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


def _core_source_or_skip() -> str:
    """Return the Core source root, or skip; ``C3C_REQUIRE_IC29=1`` turns the skip into a failure."""
    core_src = _core_source()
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
    if os.environ.get("C3C_HEADER_ATTACHED") == "1":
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