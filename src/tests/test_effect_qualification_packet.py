"""Candidate qualification preserves legacy contracts and closes effect coverage gaps."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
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
EFFECT_WORKFLOW = ROOT / ".github/workflows/final-producers-effect.yml"
NOT_ON_PR = "github.event_name != 'pull_request' && "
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
    workflow = effect_workflow()
    triggers = legacy.get("on", legacy.get(True))
    assert triggers["workflow_dispatch"]["inputs"]["packet"]["default"] == "legacy"
    bridge = legacy["jobs"]["effect-candidate"]
    assert bridge["uses"] == "./.github/workflows/final-producers-effect.yml"
    assert bridge["if"] == "github.event_name == 'workflow_dispatch' && inputs.packet == 'effect'"
    decide, approval = gate_step("freeze"), gate_step("approval")
    assert approval["env"]["QUALIFICATION_PULL_REQUEST"] == "81"
    assert '[ "$GITHUB_EVENT_NAME" = pull_request ]' in decide["run"]
    assert "qualification_approval.py verify" in approval["run"]
    assert (decide["run"] + approval["run"]).count('--harness "$GITHUB_SHA"') == 3
    assert "exit 1" in decide["run"] and "exit 1" in approval["run"]
    steps = workflow["jobs"]["final-producers"]["steps"]
    checkouts = [s["with"] for s in steps if s.get("with", {}).get("path") in ("consumer", "consumer-rebuild")]
    assert len(checkouts) == 2 and all(s["ref"] == CONSUMER for s in checkouts)
    for step in steps:
        assert "${{ inputs." not in step.get("run", "")


def effect_workflow() -> dict:
    """Load the candidate qualification workflow as data."""
    import yaml

    return yaml.safe_load(EFFECT_WORKFLOW.read_text(encoding="utf-8"))


def test_a_change_to_any_script_the_workflow_runs_starts_it() -> None:
    """A changed gate must meet the pull request check that it decides."""
    workflow = effect_workflow()
    steps = [step for job in workflow["jobs"].values() for step in job["steps"]]
    used = {name for step in steps
            for name in re.findall(r"scripts/\w+\.py", step.get("run", ""))}
    assert "scripts/check_harness_consumer_drift.py" in used
    assert used <= set(workflow.get("on", workflow.get(True))["pull_request"]["paths"])


def gate_step(step_id: str) -> dict:
    """Return one freeze-gate step by its id."""
    steps = effect_workflow()["jobs"]["freeze-gate"]["steps"]
    return next(step for step in steps if step.get("id") == step_id)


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
    step: str = "freeze", extra: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Execute one freeze gate step's own shell script and return it with what it wrote as output."""
    script = gate_step(step)["run"].replace(CONSUMER, consumer)
    gate = cwd / "gate.sh"
    gate.write_text('python() { "$TEST_PYTHON" "$@"; }\n' + script, encoding="utf-8", newline="\n")
    output = cwd / "github-output"
    output.write_text("", encoding="utf-8")
    env = dict(
        os.environ, TEST_PYTHON=Path(sys.executable).as_posix(), GITHUB_EVENT_NAME=event,
        REHEARSAL=rehearsal, DISPATCH_FREEZE_RECORD="{}", GITHUB_SHA=harness, GITHUB_OUTPUT=output.as_posix(),
        PYTHONDONTWRITEBYTECODE="1", RUNNER_TEMP=cwd.as_posix(), GITHUB_WORKSPACE=cwd.as_posix(),
        **(extra or {}),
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
    """A refusal skips visibly, as the pull request's own claim, and keeps the verdict in the log."""
    repo, consumer, harness = harness_repo(tmp_path, "src/orama/runtime.py")
    done, output = run_gate(repo, consumer=consumer, harness=harness)
    assert done.returncode == 0, done.stderr
    assert output == "mode=skip\n"
    assert '"permitted": false' in done.stdout
    assert "src/orama/runtime.py" in done.stdout
    warning = next(line for line in done.stdout.splitlines() if line.startswith("::warning::"))
    for phrase in ("skipped", "drifted", "not a rehearsal pass", "not qualification evidence",
                   "new frozen consumer and approval", "supplied by the pull request",
                   "not independently verified", "scripts/check_harness_consumer_drift.py"):
        assert phrase in warning


@needs_bash
@pytest.mark.parametrize("shadow", ["json.py", "scripts/json.py"])
def test_pr_gate_ignores_a_file_that_would_replace_a_standard_module(tmp_path: Path, shadow: str) -> None:
    """A pull request cannot choose the mode by adding its own ``json``."""
    repo, consumer, harness = harness_repo(tmp_path, "scripts/tool.py")
    (repo / shadow).write_text("raise SystemExit(1)\n", encoding="utf-8")
    done, output = run_gate(repo, consumer=consumer, harness=harness)
    assert (done.returncode, output) == (0, "mode=rehearsal\n"), done.stdout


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
    assert not any("${{" in step.get("run", "") for step in jobs["freeze-gate"]["steps"])



def token_uses() -> list[tuple[str, dict]]:
    """List every place the workflow hands a token or secret on, with the step that gets it."""

    def holds(value: object) -> bool:
        written = json.dumps(value)
        return any(mark in written for mark in ("github.token", "secrets.", "GITHUB_TOKEN:", '"GITHUB_TOKEN":', '"GH_TOKEN":'))

    workflow = effect_workflow()
    found = [("workflow env", {})] if holds(workflow.get("env", {})) else []
    for name, job in workflow["jobs"].items():
        if holds({key: value for key, value in job.items() if key != "steps"}):
            found.append((f"{name} job", {}))
        for step in job.get("steps", []):
            if holds({key: step.get(key) for key in ("env", "run", "with")}):
                found.append((f"{name}/{step.get('id', step.get('name'))}", step))
    return found


def test_no_step_reachable_on_pull_request_has_the_token() -> None:
    """Code from a pull request's checkout never runs beside the job token."""
    for place, step in token_uses():
        condition = step.get("if", "")
        assert condition.startswith(NOT_ON_PR) and "||" not in condition, place


def test_the_token_reaches_only_the_remote_approval_step() -> None:
    """Drift, freeze verify and binding are local and run without it."""
    assert [place for place, _ in token_uses()] == ["freeze-gate/approval"]
    script = gate_step("approval")["run"]
    assert "qualification_approval.py verify" in script
    assert "qualification_freeze.py" not in script and "drift" not in script


def stub_checks(tmp_path: Path, *, verify: int = 0, binding: int = 0, approval: int = 0) -> None:
    """Install stand-ins for both qualification scripts that log each call and its record."""
    (tmp_path / "scripts").mkdir()
    for name, codes in (("freeze", {"verify": verify, "binding": binding}), ("approval", {"verify": approval})):
        (tmp_path / f"scripts/qualification_{name}.py").write_text(
            "import pathlib, sys\n"
            "action = sys.argv[1]\n"
            "record = sys.argv[sys.argv.index('--record') + 1]\n"
            f"with pathlib.Path('calls').open('a') as log: log.write(f'{name} {{action}} {{record}}\\n')\n"
            "if action == 'binding': sys.stdout.write('BOUND')\n"
            f"sys.exit({codes!r}[action])\n",
            encoding="utf-8",
        )


def outputs(written: str) -> dict[str, str]:
    """Read step outputs the way the runner does; an unwritten name is absent."""
    return dict(line.split("=", 1) for line in written.splitlines())


@needs_bash
@pytest.mark.parametrize("failing", [None, "verify", "binding", "approval"])
def test_evidence_is_published_only_after_both_checks_pass(tmp_path: Path, failing: str | None) -> None:
    """A failure in either step fails the gate and publishes neither mode nor binding."""
    stub_checks(tmp_path, **({failing: 1} if failing else {}))
    done, written = run_gate(tmp_path, event="workflow_dispatch")
    first = outputs(written)
    assert "mode" not in first and "approval_binding" not in first
    if failing in ("verify", "binding"):
        assert done.returncode != 0
        assert "evidence_wanted" not in first
        return
    assert done.returncode == 0, done.stderr
    assert first["evidence_wanted"] == "true"
    assert gate_step("approval")["if"] == NOT_ON_PR + "steps.freeze.outputs.evidence_wanted == 'true'"
    done, written = run_gate(
        tmp_path, event="workflow_dispatch", step="approval",
        extra={
            "RECORD": first["record"], "CANDIDATE_BINDING": first["candidate_binding"],
            "QUALIFICATION_REPOSITORY": "owner/name", "QUALIFICATION_PULL_REQUEST": "81",
        },
    )
    calls = [line.split(" ", 2) for line in (tmp_path / "calls").read_text().splitlines()]
    assert [call[:2] for call in calls] == [["freeze", "verify"], ["freeze", "binding"], ["approval", "verify"]]
    assert len({call[2] for call in calls}) == 1
    if failing:
        assert done.returncode != 0
        assert written == ""
    else:
        assert done.returncode == 0, done.stderr
        assert outputs(written) == {"approval_binding": "BOUND", "mode": "evidence"}


@needs_bash
@pytest.mark.parametrize(
    ("mode", "binding", "allowed"),
    [
        ("skip", "", True),
        ("rehearsal", "", True),
        ("evidence", "BOUND", True),
        ("evidence", "", False),
        ("", "", False),
        ("other", "", False),
    ],
)
def test_the_gate_cannot_pass_without_a_selected_mode(tmp_path: Path, mode: str, binding: str, allowed: bool) -> None:
    """A skipped or silent step must not leave a green gate that starts the final job."""
    last = effect_workflow()["jobs"]["freeze-gate"]["steps"][-1]
    assert "if" not in last
    script = tmp_path / "mode.sh"
    script.write_text(last["run"], encoding="utf-8", newline="\n")
    done = subprocess.run(
        [BASH, "-e", script.as_posix()], env=dict(os.environ, MODE=mode, APPROVAL_BINDING=binding),
        capture_output=True, text=True, check=False,
    )
    assert (done.returncode == 0) is allowed, done.stdout + done.stderr
