"""The trusted gate judges a pull request with main's code and never runs the pull request's."""
from __future__ import annotations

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
WORKFLOWS = ROOT / ".github/workflows"
ENVIRONMENT = "trusted-gate-change"


def _load() -> ModuleType:
    """Import the gate script as a module."""
    path = ROOT / "scripts/trusted_drift_gate.py"
    spec = importlib.util.spec_from_file_location("trusted_drift_gate", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["trusted_drift_gate"] = module
    spec.loader.exec_module(module)
    return module


gate = _load()


def workflow(name: str = "trusted-drift-gate.yml") -> dict:
    """Load a workflow as data; YAML reads the key ``on`` as true."""
    import yaml

    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    data["on"] = data.pop(True, data.get("on"))
    return data


class Repo:
    """A throwaway repository with a base branch and pull request branches."""

    def __init__(self, path: Path) -> None:
        """Start with the real checker, one runtime file and one document."""
        self.path = path
        path.mkdir()
        self.git("init", "-q", "-b", "main")
        (path / "scripts").mkdir()
        shutil.copy(ROOT / "scripts/check_harness_consumer_drift.py", path / "scripts")
        self.consumer = self.commit({"src/orama/a.py": "1\n", "requirements/x": "1\n"})

    def git(self, *args: str, text: str | None = None) -> str:
        """Run git without the user's identity, hooks, signing or line-ending rules."""
        return subprocess.run(
            ["git", "-C", str(self.path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=no-hooks", "-c", "core.autocrlf=false",
             *args],
            input=None if text is None else text.encode("utf-8"), capture_output=True, check=True,
        ).stdout.decode("utf-8").strip()

    def commit(self, files: dict[str, str | None]) -> str:
        """Write or (for ``None``) delete files, commit, and return the commit id."""
        for name, text in files.items():
            target = self.path / name
            if text is None:
                target.unlink()
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def branch(self, files: dict[str, str | None]) -> str:
        """Commit files on a new branch from main, return its commit, and go back to main."""
        self.git("checkout", "-q", "-b", f"pr-{len(self.git('branch').splitlines())}")
        head = self.commit(files)
        self.git("checkout", "-q", "main")
        return head

    def classify(self, head: str, *, base: str | None = None, consumer: str | None = None,
                 ) -> tuple[int, str, str]:
        """Run the command the way the workflow does; return exit code, printed text and output."""
        output = self.path.parent / "output"
        output.write_text("", encoding="utf-8")
        done = subprocess.run(
            [sys.executable, "-I", str(ROOT / "scripts/trusted_drift_gate.py"), "classify",
             "--repo", str(self.path), "--base", base or self.git("rev-parse", "main"),
             "--head", head, "--consumer", consumer or self.consumer],
            capture_output=True, encoding="utf-8", check=False,
            env={**os.environ, "GITHUB_OUTPUT": str(output),
                 "GITHUB_STEP_SUMMARY": str(self.path.parent / "summary")},
        )
        assert done.stderr == ""
        return done.returncode, done.stdout, output.read_text(encoding="utf-8")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    """Return a fresh throwaway repository."""
    return Repo(tmp_path / "repo")


@pytest.mark.parametrize(("path", "verdict"), [
    ("requirements/x", "NOT drifted"), ("src/orama/a.py", "drifted: skipping"),
])
def test_an_untouched_gate_needs_no_approval(repo: Repo, path: str, verdict: str) -> None:
    """The real verdict is shown either way, and it decides nothing by itself."""
    code, text, output = repo.classify(repo.branch({path: "2\n"}))
    assert (code, output) == (0, "gate_changed=false\n")
    assert f"checker: {verdict}" in text
    assert "not a rehearsal pass" in text


@pytest.mark.parametrize("files", [
    {"scripts/check_harness_consumer_drift.py": "import sys; sys.exit(1)\n"},
    {"scripts/check_harness_consumer_drift.py": None},
    {"scripts/json.py": "x = 1\n"},
    {".github/workflows/any.yml": "on: push\n"},
    {".gitattributes": "* text\n"},
    {"docs/.gitattributes": "* text\n"},
])
def test_a_changed_gate_needs_approval(repo: Repo, files: dict[str, str | None]) -> None:
    """A change, a deletion and a new file count, wherever the protected path is."""
    code, text, output = repo.classify(repo.branch(files))
    assert (code, output) == (0, "gate_changed=true\n")
    assert gate.safe(next(iter(files))) in text


def test_a_file_moved_out_of_scripts_counts(repo: Repo) -> None:
    """Rename detection must not hide the protected side."""
    old = "scripts/check_harness_consumer_drift.py"
    body = (repo.path / old).read_text(encoding="utf-8")
    assert repo.classify(repo.branch({old: None, "docs/moved.py": body}))[2] == "gate_changed=true\n"


def test_the_verdict_comes_from_this_checkout_not_from_the_pull_request(repo: Repo) -> None:
    """A checker that always refuses is reported, but main's verdict is the one shown."""
    refusing = "import sys; print('{\"permitted\": false}'); sys.exit(1)\n"
    _, text, output = repo.classify(repo.branch({"scripts/check_harness_consumer_drift.py": refusing}))
    assert "checker: NOT drifted" in text and output == "gate_changed=true\n"


def test_the_same_change_on_main_does_not_hide_a_changed_gate(repo: Repo) -> None:
    """If main later reverts it, the pull request would bring it back with a green result."""
    new = {"scripts/tool.py": "new\n"}
    head = repo.branch(new)
    then = repo.commit({**new, "docs/other.md": "x\n"})  # not the same commit as the head
    assert repo.git("diff", "--name-only", then, repo.git("merge-tree", "--write-tree", then, head)) == ""
    assert repo.classify(head)[2] == "gate_changed=true\n"


def test_a_change_that_only_main_made_is_not_the_pull_requests(repo: Repo) -> None:
    """An old branch that touched no protected path stays green when main moves."""
    head = repo.branch({"requirements/x": "2\n"})
    before = repo.classify(head)[2]
    repo.commit({"scripts/tool.py": "new\n"})
    assert before == repo.classify(head)[2] == "gate_changed=false\n"


def test_a_conflict_a_foreign_history_and_a_missing_commit_are_errors(repo: Repo) -> None:
    """Without a merge or a verdict there is no output, so the last job refuses."""
    conflict = repo.branch({"requirements/x": "2\n"})
    repo.commit({"requirements/x": "3\n"})
    foreign = repo.git("commit-tree", repo.git("rev-parse", "main^{tree}"), "-m", "x")
    good = repo.branch({"requirements/y": "1\n"})
    for arguments in ({"head": conflict}, {"head": foreign}, {"head": "0" * 40}, {"head": "main"},
                      {"head": good, "consumer": "0" * 40}, {"head": good, "base": "g" * 40}):
        code, text, output = repo.classify(**arguments)
        assert (code, output) == (2, ""), arguments
        assert text.startswith("::error::Trusted drift gate: ") and text.count("\n") == 1


def test_hostile_file_names_cannot_write_to_the_log(repo: Repo) -> None:
    """Built as tree objects, because Windows cannot hold such names on disk."""
    hostile = ["scripts/a\n::error::x\n##[group]", "scripts/```<b>", "scripts/é"]
    blob = repo.git("rev-parse", "main:requirements/x")
    entries = "".join(f"100644 blob {blob}\t{name.removeprefix('scripts/')}\0" for name in hostile)
    listing = repo.git("ls-tree", "-z", "main:scripts") + entries
    scripts = repo.git("mktree", "-z", text=listing)
    top = "".join(
        f"040000 tree {scripts}\tscripts\0" if line.endswith("\tscripts") else f"{line}\0"
        for line in repo.git("ls-tree", "-z", "main").split("\0") if line)
    head = repo.git("commit-tree", repo.git("mktree", "-z", text=top), "-p", "main", "-m", "x")
    code, text, output = repo.classify(head)
    assert (code, output) == (0, "gate_changed=true\n")
    assert text.isascii() and "::" not in text and "##[" not in text and "<b>" not in text
    fenced = text.split("```json\n")[1].split("\n```")[0]
    assert {json.loads(line) for line in fenced.splitlines()} == set(hostile)


def test_a_long_list_is_cut_and_says_so(repo: Repo) -> None:
    """The operator is told that the list is not complete."""
    files = {f"scripts/f{number:03}.py": "x\n" for number in range(gate.SHOWN + 3)}
    assert "3 more not shown." in repo.classify(repo.branch(files))[1]


@pytest.mark.parametrize(("body", "expected"), [
    ("import sys; print('{\"permitted\": false}'); sys.exit(1)", False),
    ("print('{\"permitted\": true}')", True),
    ("print('{\"permitted\": false}')", None),
    ("import sys; print('{\"permitted\": true}'); sys.exit(1)", None),
    ("print('{\"permitted\": 1}')", None),
    ("import sys; sys.exit(1)", None),
    ("print('[]')", None),
])
def test_only_a_consistent_verdict_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str, expected: bool | None,
) -> None:
    """A crash also exits 1, so the exit code alone is no verdict."""
    checker = tmp_path / "checker.py"
    checker.write_text(body, encoding="utf-8")
    monkeypatch.setattr(gate, "CHECKER", checker)
    if expected is None:
        with pytest.raises(gate.GateError):
            gate.drift_permitted(".", "c", "m")
    else:
        assert gate.drift_permitted(".", "c", "m") is expected


def review(state: str, environment: str = ENVIRONMENT) -> dict:
    """Return one entry of a run's review history."""
    return {"state": state, "environments": [{"name": environment}], "user": {}, "comment": ""}


RESULTS = ("success", "failure", "cancelled", "skipped", "")


def test_only_two_combinations_of_job_results_pass() -> None:
    """Every other combination, also an empty or unknown one, refuses."""
    for history, expected in (
        ([review("approved")], {("success", "false", "skipped"), ("success", "true", "success")}),
        ([], {("success", "false", "skipped")}),
    ):
        passed = {
            (classified, changed, approval)
            for classified in RESULTS for changed in ("true", "false", "", "True") for approval in RESULTS
            if gate.decide(classified, changed, approval, history, ENVIRONMENT)
        }
        assert passed == expected


@pytest.mark.parametrize("history", [
    [], [review("rejected")], [review("pending")], [review("approved", "other")],
    [review("approved"), review("rejected")],
])
def test_a_green_job_without_a_recorded_approval_is_refused(history: list) -> None:
    """A missing environment is created without protection, and its job then succeeds at once."""
    assert not gate.decide("success", "true", "success", history, ENVIRONMENT)


def decide_command(
    approvals: Path, classified: str = "success", changed: str = "true", approval: str = "success",
) -> subprocess.CompletedProcess[str]:
    """Run ``decide`` as the workflow does, with the job results in the environment."""
    return subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts/trusted_drift_gate.py"), "decide",
         "--approvals", str(approvals), "--environment", ENVIRONMENT],
        capture_output=True, text=True, check=False,
        env={**os.environ, "CLASSIFY_RESULT": classified, "GATE_CHANGED": changed,
             "APPROVAL_RESULT": approval},
    )


@pytest.mark.parametrize("text", [None, "", "{}", "[1]", '[{"state": "approved"}]', '{"message": "x"}'])
def test_an_unreadable_history_is_an_error(tmp_path: Path, text: str | None) -> None:
    """A missing file (``None``) and an API error page are not an approval."""
    history = tmp_path / "approvals.json"
    if text is not None:
        history.write_text(text, encoding="utf-8")
    done = decide_command(history)
    assert done.returncode == 2 and done.stdout.startswith("::error::") and done.stderr == ""
    assert "review history" in done.stdout


@pytest.mark.parametrize(("classified", "changed", "approval", "code"), [
    ("success", "false", "skipped", 0),
    ("success", "false", "success", 1),
    ("success", "false", "failure", 1),
    ("success", "true", "skipped", 1),
    ("success", "true", "failure", 1),
    ("success", "true", "cancelled", 1),
    ("success", "", "skipped", 1),
    ("success", "maybe", "success", 1),
    ("failure", "false", "skipped", 1),
    ("failure", "true", "success", 1),
    ("cancelled", "", "skipped", 1),
    ("", "false", "skipped", 1),
])
def test_the_history_is_opened_only_when_it_can_matter(
    tmp_path: Path, classified: str, changed: str, approval: str, code: int,
) -> None:
    """An ordinary pull request passes without it, and no other row turns into an error."""
    done = decide_command(tmp_path / "absent.json", classified, changed, approval)
    assert (done.returncode, done.stderr) == (code, ""), done.stdout
    assert ("::error::" in done.stdout) is bool(code)


@pytest.mark.parametrize(("state", "code"), [("approved", 0), ("rejected", 1)])
def test_a_protected_change_follows_the_recorded_review(tmp_path: Path, state: str, code: int) -> None:
    """The command reads the file when the gate changed and the approval job succeeded."""
    history = tmp_path / "approvals.json"
    history.write_text(json.dumps([review(state)]), encoding="utf-8")
    assert decide_command(history).returncode == code


# Fails the first $GH_FAILURES calls, and prints a plausible approval while failing.
FAKE_GH = """#!/bin/sh
echo "$*" >> "$FAKE_LOG/gh"
printf '%s' "$GH_BODY"
[ "$(wc -l < "$FAKE_LOG/gh")" -gt "$GH_FAILURES" ]
"""
FAKE_SLEEP = """#!/bin/sh
echo "$1" >> "$FAKE_LOG/sleep"
"""


@needs_bash
@pytest.mark.parametrize(("changed", "approval", "failures", "code", "calls", "waits"), [
    ("false", "skipped", 9, 0, 0, []),
    ("true", "success", 0, 0, 1, []),
    ("true", "success", 2, 0, 3, ["2", "4"]),
    ("true", "success", 9, 2, 3, ["2", "4"]),
])
def test_the_decide_step_asks_github_only_for_a_protected_change(
    tmp_path: Path, changed: str, approval: str, failures: int, code: int, calls: int,
    waits: list[str],
) -> None:
    """The step's own shell script, with a fake ``gh`` and ``sleep`` first on the path."""
    for name, body in (("gh", FAKE_GH), ("sleep", FAKE_SLEEP)):
        fake = tmp_path / "bin" / name
        fake.parent.mkdir(exist_ok=True)
        fake.write_text(body, encoding="utf-8", newline="\n")
        fake.chmod(0o755)
    step = workflow()["jobs"]["trusted-drift-gate"]["steps"][-1]
    script = tmp_path / "step.sh"
    # The path is set inside bash: Git Bash puts its own tools before an inherited PATH.
    script.write_text(
        'PATH="$(cd "$FAKE_LOG/bin" && pwd):$PATH"\npython() { "$TEST_PYTHON" "$@"; }\n'
        + step["run"], encoding="utf-8", newline="\n")
    done = subprocess.run(
        [BASH, "-e", script.as_posix()], cwd=ROOT, capture_output=True, text=True, check=False,
        env={**os.environ, "TEST_PYTHON": Path(sys.executable).as_posix(),
             "FAKE_LOG": tmp_path.as_posix(), "RUNNER_TEMP": tmp_path.as_posix(),
             "GH_BODY": json.dumps([review("approved")]), "GH_FAILURES": str(failures),
             "GITHUB_REPOSITORY": "owner/name", "RUN_ID": "7", "CLASSIFY_RESULT": "success",
             "GATE_CHANGED": changed, "APPROVAL_RESULT": approval},
    )
    assert done.returncode == code, done.stdout + done.stderr
    logs = {name: (tmp_path / name).read_text(encoding="utf-8").splitlines()
            if (tmp_path / name).exists() else [] for name in ("gh", "sleep")}
    assert logs["gh"] == ["api repos/owner/name/actions/runs/7/approvals"] * calls
    assert logs["sleep"] == waits
    assert ("::error::" in done.stdout) is bool(code)


def test_the_workflow_runs_from_main_with_read_access_only() -> None:
    """The trigger, the permissions and the lack of filters are the security boundary."""
    flow = workflow()
    assert flow["on"] == {"pull_request_target": {
        "branches": ["main"], "types": ["opened", "synchronize", "reopened", "ready_for_review"]}}
    assert flow["permissions"] == {"contents": "read"}
    assert {name: job.get("permissions") for name, job in flow["jobs"].items()} == {
        "classify": None, "operator-approval": {},
        "trusted-drift-gate": {"actions": "read", "contents": "read"}}
    text = (WORKFLOWS / "trusted-drift-gate.yml").read_text(encoding="utf-8")
    code = "\n".join(line.split(" #")[0] for line in text.splitlines() if not line.lstrip().startswith("#"))
    for word in ("secrets.", "write", "cache", "allow-unsafe-pr-checkout", "pip ", "repository:"):
        assert word not in code


def test_the_workflow_never_checks_out_or_runs_the_pull_request() -> None:
    """Every checkout names main's commit, and every program is main's script in isolated mode."""
    steps = [step for job in workflow()["jobs"].values() for step in job["steps"]]
    checkouts = [step["with"] for step in steps if "uses" in step]
    assert len(checkouts) == 2
    assert all(step["uses"].startswith("actions/checkout@") for step in steps if "uses" in step)
    for inputs in checkouts:
        assert inputs["ref"] == "${{ github.sha }}" and inputs["persist-credentials"] is False
    runs = "\n".join(step.get("run", "") for step in steps)
    assert "${{" not in runs
    assert set(re.findall(r"python\S*.*?\.py", runs)) == {"python -I scripts/trusted_drift_gate.py"}
    assert not re.search(r"git\s+(checkout|switch|restore|reset|merge|pull|worktree)\b", runs)


def test_the_required_job_always_runs_and_the_approval_job_waits() -> None:
    """A skipped job counts as success, so the last job may never be skipped."""
    jobs = workflow()["jobs"]
    assert jobs["trusted-drift-gate"]["if"] == "always()"
    assert jobs["trusted-drift-gate"]["needs"] == ["classify", "operator-approval"]
    assert jobs["operator-approval"]["if"] == "needs.classify.outputs.gate_changed == 'true'"
    assert jobs["operator-approval"]["environment"] == ENVIRONMENT
    assert not any("continue-on-error" in str(job) for job in jobs.values())
    owners = [path.name for path in WORKFLOWS.glob("*.y*ml")
              if "trusted-drift-gate" in workflow(path.name)["jobs"]]
    assert owners == ["trusted-drift-gate.yml"]


def test_both_workflows_judge_the_same_frozen_consumer() -> None:
    """A new consumer must reach both."""
    classify = next(s for s in workflow()["jobs"]["classify"]["steps"] if s.get("id") == "classify")
    freeze = next(s for s in workflow("final-producers-effect.yml")["jobs"]["freeze-gate"]["steps"]
                  if s.get("id") == "freeze")
    asked = re.findall(r"check_harness_consumer_drift\.py ([0-9a-f]{40})", freeze["run"])
    assert asked == [classify["env"]["CONSUMER"]]


@needs_bash
@pytest.mark.parametrize("moved", [False, True])
def test_the_classify_step_reads_the_pull_request_as_objects(repo: Repo, tmp_path: Path, moved: bool) -> None:
    """The step's own shell script, against a local remote: right head, or refused if it moved."""
    shutil.copy(ROOT / "scripts/trusted_drift_gate.py", repo.path / "scripts")
    repo.commit({})
    head = repo.branch({"scripts/json.py": "raise SystemExit('the pull request ran')\n"})
    repo.git("update-ref", "refs/pull/7/head", head)
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "-c", "core.autocrlf=false", str(repo.path), str(clone)], check=True)
    step = next(s for s in workflow()["jobs"]["classify"]["steps"] if s.get("id") == "classify")
    script = tmp_path / "step.sh"
    script.write_text('python() { "$TEST_PYTHON" "$@"; }\n' + step["run"], encoding="utf-8", newline="\n")
    output = tmp_path / "github-output"
    output.write_text("", encoding="utf-8")
    done = subprocess.run(
        [BASH, "-e", script.as_posix()], cwd=clone, capture_output=True, text=True, check=False,
        env={**os.environ, "TEST_PYTHON": Path(sys.executable).as_posix(), "NUMBER": "7",
             "HEAD_SHA": "0" * 40 if moved else head, "CONSUMER": repo.consumer,
             "GITHUB_SHA": repo.git("rev-parse", "main"), "GITHUB_OUTPUT": output.as_posix()},
    )
    assert done.returncode == int(moved), done.stdout + done.stderr
    assert output.read_text(encoding="utf-8") == ("" if moved else "gate_changed=true\n")
    assert not (clone / "scripts/json.py").exists() and "the pull request ran" not in done.stdout
