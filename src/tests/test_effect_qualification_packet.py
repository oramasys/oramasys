"""Candidate qualification preserves legacy contracts and closes effect coverage gaps."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

from tests.bash_support import BASH, needs_bash

ROOT = Path(__file__).resolve().parents[2]
CONSUMER = "02e4f6d7b0b24a50fa3f50f11977cbccf2915bcb"
PRODUCER = "cf3a300c6d39092ab64df54f0d1ab3fea3db3c38"
EFFECT_MODULES = [
    "src/tests/effect_interop/test_signed_effect_grant.py",
    "src/tests/test_effect_grant_composition.py",
    "src/tests/test_final_boundary.py",
    "src/tests/test_inert_effect_api.py",
    "src/tests/test_inert_effect_integration.py",
    "src/tests/test_inert_effect_process_crashes.py",
    "src/tests/test_sealed_effect_qualification.py",
    "src/tests/test_sealed_inert_driver.py",
]


def load(name: str) -> ModuleType:
    """Load a repository-owned validator without modifying its behavior."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def candidate() -> tuple[dict, dict, dict]:
    """Construct the reviewed candidate from independent legacy source documents."""
    plan = json.loads((ROOT / "requirements/final-producers-install-plan.v1.json").read_text())
    manifest = json.loads((ROOT / "requirements/compatibility-manifest.v3.json").read_text())
    packet = json.loads((ROOT / "requirements/qualification-coverage-packet.v1.json").read_text())
    plan["schema"] = 2
    plan["consumer"]["commit"] = CONSUMER
    plan["producers"]["grant-authority"]["commit"] = PRODUCER
    manifest["consumer"]["sha"] = CONSUMER
    manifest["producers"]["grant-authority"]["candidate"] = PRODUCER
    for cell in manifest["cells"]:
        if cell["profile"] == "final-producers":
            cell["candidate_set"]["grant-authority"] = PRODUCER
    packet["packet_version"] = 2
    packet["required_modules"] = sorted(packet["required_modules"] + EFFECT_MODULES)
    packet["required_environment"] = sorted(packet["required_environment"] + ["ORAMA_EFFECT_INTEROP_REQUIRED"])
    return plan, manifest, packet


def test_schema_two_emits_the_merged_producer_without_changing_legacy() -> None:
    """The new consumer tuple is valid only under the explicitly newer schema."""
    tool = load("final_set_install_plan")
    plan, manifest, _ = candidate()
    assert tool.emit_requirements(plan, manifest)[-1] == (
        "oramasys-phylax @ git+https://github.com/oramasys/phylax.git@" + PRODUCER
    )
    plan["schema"] = 1
    with pytest.raises(ValueError):
        tool.validate_plan(plan, manifest)


@pytest.mark.parametrize("mutation", ["short", "foreign", "extra", "mismatch", "schema"])
def test_schema_two_refuses_unbound_consumer(mutation: str) -> None:
    """No malformed or differently bound consumer can reuse a packet."""
    tool = load("final_set_install_plan")
    plan, manifest, _ = candidate()
    if mutation == "short":
        plan["consumer"]["commit"] = "02e4f6d"
    elif mutation == "foreign":
        plan["consumer"]["repository"] = "foreign/repo"
    elif mutation == "extra":
        plan["consumer"]["extra"] = True
    elif mutation == "mismatch":
        manifest["consumer"]["sha"] = "a" * 40
    else:
        plan["schema"] = 3
    with pytest.raises(ValueError):
        tool.validate_plan(plan, manifest)


def test_version_two_preserves_legacy_and_requires_real_effect_modules() -> None:
    """Removing effect or legacy coverage invalidates the proposed packet."""
    tool = load("validate_coverage_packet")
    _, manifest, packet = candidate()
    assert tool.validate_packet(packet, manifest, ROOT) == []
    for name in (EFFECT_MODULES[0], "src/tests/core_gate/test_delivery_seam.py"):
        changed = copy.deepcopy(packet)
        changed["required_modules"].remove(name)
        assert tool.validate_packet(changed, manifest, ROOT)
    packet["required_environment"].remove("ORAMA_EFFECT_INTEROP_REQUIRED")
    assert tool.validate_packet(packet, manifest, ROOT)


def test_collection_refuses_missing_real_effect_test_or_gate() -> None:
    """A passing legacy subset is not a passing effect qualification run."""
    tool = load("collection_gate")
    _, _, packet = candidate()
    nodes = [name + "::test_contract" for name in packet["required_modules"]]
    env = {name: "1" for name in packet["required_environment"]}
    env["ORAMA_DOCS_V2_REGISTRY"] = "registry.json"
    assert tool.check_collection(packet, nodes, env) == []
    assert tool.check_collection(packet, nodes[1:], env)
    env.pop("ORAMA_EFFECT_INTEROP_REQUIRED")
    assert tool.check_collection(packet, nodes, env)


def test_committed_candidate_documents_validate_as_one_tuple() -> None:
    """The shipped packet actually binds the intended producer, consumer and coverage."""
    base = ROOT / "requirements/effect-qualification"
    plan = json.loads((base / "install-plan.v2.json").read_text())
    manifest = json.loads((base / "manifest.v3.json").read_text())
    packet = json.loads((base / "coverage.v2.json").read_text())
    load("final_set_install_plan").validate_plan(plan, manifest)
    assert load("validate_coverage_packet").validate_packet(packet, manifest, ROOT) == []
    assert plan["consumer"]["commit"] == CONSUMER
    assert plan["producers"]["grant-authority"]["commit"] == PRODUCER


def test_dispatch_bridge_preserves_legacy_default_and_gates_candidate_evidence() -> None:
    """An unapproved PR cannot select evidence; explicit dispatch binds the new tuple."""
    import yaml

    legacy = yaml.safe_load((ROOT / ".github/workflows/final-producers.yml").read_text())
    workflow = yaml.safe_load((ROOT / ".github/workflows/final-producers-effect.yml").read_text())
    triggers = legacy.get("on", legacy.get(True))
    assert triggers["workflow_dispatch"]["inputs"]["packet"]["default"] == "legacy"
    bridge = legacy["jobs"]["effect-candidate"]
    assert bridge["uses"] == "./.github/workflows/final-producers-effect.yml"
    assert bridge["if"] == "github.event_name == 'workflow_dispatch' && inputs.packet == 'effect'"
    gate = workflow["jobs"]["freeze-gate"]["steps"][-1]
    assert gate["env"]["QUALIFICATION_PULL_REQUEST"] == "81"
    script = gate["run"]
    assert '[ "$GITHUB_EVENT_NAME" = pull_request ]' in script
    assert "qualification_approval.py verify" in script
    assert script.count('--harness "$GITHUB_SHA"') == 3
    assert "exit 1" in script
    steps = workflow["jobs"]["final-producers"]["steps"]
    checkouts = [s["with"] for s in steps if s.get("with", {}).get("path") in ("consumer", "consumer-rebuild")]
    assert len(checkouts) == 2 and all(s["ref"] == CONSUMER for s in checkouts)
    for step in steps:
        assert "${{ inputs." not in step.get("run", "")


def effect_workflow() -> dict:
    """Load the candidate qualification workflow as data."""
    import yaml

    return yaml.safe_load((ROOT / ".github/workflows/final-producers-effect.yml").read_text(encoding="utf-8"))


def git(repo: Path, *args: str) -> str:
    """Run git in a throwaway repository, isolated from user hooks and signing."""
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", "-c", "core.hooksPath=no-hooks", *args],
        capture_output=True, text=True, check=True,
    )
    return done.stdout.strip()


def harness_repo(tmp_path: Path, changed: str) -> tuple[Path, str, str]:
    """Build consumer and harness commits that differ by one path, with the real drift script."""
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy(ROOT / "scripts/check_harness_consumer_drift.py", repo / "scripts")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "consumer")
    consumer = git(repo, "rev-parse", "HEAD")
    (repo / changed).parent.mkdir(parents=True, exist_ok=True)
    (repo / changed).write_text("x\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "harness")
    return repo, consumer, git(repo, "rev-parse", "HEAD")


def run_gate(
    cwd: Path, *, event: str = "pull_request", rehearsal: str = "",
    consumer: str = CONSUMER, harness: str = "HEAD",
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Execute the freeze gate's own shell script and return it with what it wrote as output."""
    script = effect_workflow()["jobs"]["freeze-gate"]["steps"][-1]["run"].replace(CONSUMER, consumer)
    gate = cwd / "gate.sh"
    gate.write_text('python() { "$TEST_PYTHON" "$@"; }\n' + script, encoding="utf-8", newline="\n")
    output = cwd / "github-output"
    output.write_text("", encoding="utf-8")
    env = dict(
        os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), GITHUB_EVENT_NAME=event,
        REHEARSAL=rehearsal, GITHUB_SHA=harness, GITHUB_OUTPUT=output.as_posix(),
        PYTHONDONTWRITEBYTECODE="1",
    )
    done = subprocess.run(
        [BASH, "-e", gate.as_posix()], cwd=cwd, env=env, capture_output=True, text=True, check=False,
    )
    return done, output.read_text(encoding="utf-8")


def stub_drift(tmp_path: Path, body: str) -> None:
    """Install a stand-in drift script that also records that it ran."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/check_harness_consumer_drift.py").write_text(
        "import pathlib, sys\npathlib.Path('drift-ran').touch()\n" + body + "\n", encoding="utf-8",
    )


@needs_bash
def test_pr_gate_rehearses_when_the_drift_script_allows_the_harness(tmp_path: Path) -> None:
    """A harness that only changed tooling is still rehearsed."""
    repo, consumer, harness = harness_repo(tmp_path, "scripts/tool.py")
    done, output = run_gate(repo, consumer=consumer, harness=harness)
    assert done.returncode == 0, done.stderr
    assert output == "mode=rehearsal\n"
    assert '"permitted": true' in done.stdout


@needs_bash
def test_pr_gate_skips_with_a_warning_when_the_drift_script_refuses(tmp_path: Path) -> None:
    """A genuine refusal skips visibly and keeps the verdict in the log."""
    repo, consumer, harness = harness_repo(tmp_path, "src/orama/runtime.py")
    done, output = run_gate(repo, consumer=consumer, harness=harness)
    assert done.returncode == 0, done.stderr
    assert output == "mode=skip\n"
    assert '"permitted": false' in done.stdout
    assert "src/orama/runtime.py" in done.stdout
    warning = next(line for line in done.stdout.splitlines() if line.startswith("::warning::"))
    for phrase in ("skipped", "drifted", "not a rehearsal pass", "not qualification evidence",
                   "new frozen consumer and approval"):
        assert phrase in warning


@needs_bash
def test_pr_gate_fails_when_the_consumer_commit_is_missing(tmp_path: Path) -> None:
    """A git error from the real drift script is not a refusal."""
    repo, _, harness = harness_repo(tmp_path, "src/orama/runtime.py")
    done, output = run_gate(repo, harness=harness)
    assert done.returncode == 1
    assert output == ""


@needs_bash
@pytest.mark.parametrize(
    "body",
    [
        "raise RuntimeError('crash')",
        "sys.exit(1)",
        "print('not json'); sys.exit(1)",
        "print('{}'); sys.exit(1)",
        "print('[]'); sys.exit(1)",
        """print('{"permitted": "false"}'); sys.exit(1)""",
        """print('{"permitted": 0}'); sys.exit(1)""",
        """print('{"permitted": true}'); sys.exit(1)""",
        """print('{"permitted": false}'); sys.exit(0)""",
        "sys.exit(0)",
        """print('{"permitted": false}'); sys.exit(2)""",
        """print('{"permitted": false}'); sys.exit(3)""",
    ],
)
def test_pr_gate_fails_without_a_consistent_verdict(tmp_path: Path, body: str) -> None:
    """Only an exit code and a boolean verdict that agree may choose a mode."""
    stub_drift(tmp_path, body)
    done, output = run_gate(tmp_path)
    assert (tmp_path / "drift-ran").exists()
    assert done.returncode == 1, done.stdout
    assert output == ""
    assert "::error::" in done.stdout


@needs_bash
@pytest.mark.parametrize("event", ["workflow_dispatch", "push"])
def test_non_pr_rehearsal_never_consults_drift_or_skips(tmp_path: Path, event: str) -> None:
    """An explicit rehearsal stays a rehearsal; the final job's own drift check fails it."""
    stub_drift(tmp_path, """print('{"permitted": false}'); sys.exit(1)""")
    done, output = run_gate(tmp_path, event=event, rehearsal="true")
    assert done.returncode == 0, done.stderr
    assert output == "mode=rehearsal\n"
    assert not (tmp_path / "drift-ran").exists()


def test_skip_mode_runs_nothing_and_the_final_job_still_checks_drift() -> None:
    """Skip disables the only job that builds or uploads; its drift check stays fail-closed."""
    jobs = effect_workflow()["jobs"]
    assert set(jobs) == {"freeze-gate", "final-producers"}
    checkout = jobs["freeze-gate"]["steps"][0]["with"]
    assert checkout == {"fetch-depth": 0, "persist-credentials": False}
    final = jobs["final-producers"]
    assert final["needs"] == "freeze-gate"
    assert final["if"] == "needs.freeze-gate.outputs.mode != 'skip'"
    assert not any("upload-artifact" in step.get("uses", "") for step in jobs["freeze-gate"]["steps"])
    drift = f'python scripts/check_harness_consumer_drift.py {CONSUMER} "$GITHUB_SHA"'
    lines = [line.strip() for step in final["steps"] for line in step.get("run", "").splitlines()]
    assert drift in lines
    assert "${{" not in jobs["freeze-gate"]["steps"][-1]["run"]

