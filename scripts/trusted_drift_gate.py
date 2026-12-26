"""Decide, from ``main``'s own code, whether a pull request may be trusted to skip its rehearsal.

The effect workflow runs on ``pull_request``, so the pull request supplies the code that decides
the skip. This script runs from the default branch (``trusted-drift-gate.yml``) and reads the pull
request only as git objects: it never checks out, imports or runs any of it.

    trusted_drift_gate.py classify --base SHA --head SHA --consumer SHA [--repo DIR]
    trusted_drift_gate.py decide --approvals FILE --environment NAME

``classify`` reports whether the deciding code changed, and the verdict of this checkout's drift
checker on the merge. ``decide`` reads the job results from ``CLASSIFY_RESULT``, ``GATE_CHANGED``
and ``APPROVAL_RESULT``; it opens the approvals file only for a changed gate whose approval job
succeeded, and a file it needs but cannot read is an error. Exit 0 means the step succeeded, 1
refused, 2 an error. Every value that a pull request can influence is printed only through
``safe``.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

CHECKER = Path(__file__).resolve().with_name("check_harness_consumer_drift.py")
PROTECTED_PREFIXES = (".github/", "scripts/")
PROTECTED_NAMES = frozenset({".gitattributes"})  # it can change how a checkout writes a file
SHOWN = 50
IDENTITY = {
    f"GIT_{role}_{field}": value
    for role in ("AUTHOR", "COMMITTER")
    for field, value in (("NAME", "trusted-drift-gate"), ("EMAIL", "gate@example.invalid"),
                         ("DATE", "2000-01-01T00:00:00+0000"))
}


class GateError(Exception):
    """No trustworthy answer is possible; the gate must fail."""


def safe(value: object) -> str:
    """Return ASCII JSON on one line that cannot hold a workflow command or a code fence."""
    text = json.dumps(value)
    for mark in "#:`<>":  # they occur only inside strings here, where the escape is equivalent
        text = text.replace(mark, f"\\u{ord(mark):04x}")
    return text


def _git(repo: str, *args: str) -> subprocess.CompletedProcess[bytes]:
    """Run git on the real objects, whatever ``git replace`` or the caller's identity says."""
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", repo, *args],
        capture_output=True, check=False, env={**os.environ, **IDENTITY},
    )


def _ids(repo: str, what: str, *args: str) -> list[str]:
    """Return the object ids git prints; its own message is never shown, only what failed."""
    done = _git(repo, *args)
    ids = done.stdout.decode("ascii", "replace").split()
    if done.returncode != 0 or not ids:
        raise GateError(what)
    return ids


def commit_id(repo: str, label: str, revision: str) -> str:
    """Return the full id of a commit given by its full id; refuse names and anything else."""
    if len(revision) != 40 or set(revision) - set("0123456789abcdef"):
        raise GateError(f"{label} is not a full commit id")
    return _ids(repo, f"{label} is not a commit in this checkout",
                "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")[0]


def merge_commit(repo: str, base: str, head: str) -> str:
    """Return a commit holding the merge of ``base`` and ``head``, built without a checkout."""
    tree = _ids(repo, "the pull request does not merge cleanly",
                "merge-tree", "--write-tree", "--no-messages", base, head)[0]
    return _ids(repo, "the merge commit could not be written",
                "commit-tree", tree, "-p", base, "-p", head, "-m", "trusted drift gate")[0]


def changed_paths(repo: str, old: str, new: str) -> set[str]:
    """Return every path that differs between two commits; both sides of a rename count."""
    done = _git(
        repo, "-c", "diff.ignoreSubmodules=none", "diff", "--name-only", "-z", "--no-renames",
        "--ignore-submodules=none", "--no-ext-diff", "--no-textconv", old, new, "--")
    if done.returncode != 0:
        raise GateError("the changed paths could not be listed")
    return {name.decode("utf-8", "surrogateescape") for name in done.stdout.split(b"\0") if name}


def protected(paths: set[str]) -> list[str]:
    """Return the paths that can change how the skip is decided."""
    return sorted(path for path in paths
                  if path.startswith(PROTECTED_PREFIXES)
                  or path.rsplit("/", 1)[-1] in PROTECTED_NAMES)


def gate_changes(repo: str, base: str, head: str, merge: str) -> list[str]:
    """Return the protected paths the pull request changes, in the merge or since it branched.

    The merge alone is not enough. If the head and ``main`` made the same change, the merge shows
    nothing, but once ``main`` reverts it, merging the head brings it back. A head that touched no
    protected path since it branched can never do that, so its result stays true when ``main`` moves.
    """
    found = set(protected(changed_paths(repo, base, merge)))
    for fork in _ids(repo, "the pull request shares no history with the base",
                     "merge-base", "--all", base, head):
        found.update(protected(changed_paths(repo, fork, head)))
    return sorted(found)


def drift_permitted(repo: str, consumer: str, merge: str) -> bool:
    """Ask this checkout's own checker; its exit code and its verdict must agree."""
    done = subprocess.run(
        [sys.executable, "-I", str(CHECKER), consumer, merge, "--repo", repo],
        capture_output=True, check=False,
    )
    try:
        verdict = json.loads(done.stdout)["permitted"]
    except (ValueError, KeyError, TypeError):
        verdict = None
    if type(verdict) is not bool or done.returncode != (0 if verdict else 1):
        raise GateError(f"the drift checker gave no consistent verdict (exit {done.returncode})")
    return verdict


def _write(variable: str, text: str) -> None:
    """Append to the file a GitHub runner names in ``variable``; do nothing outside a runner."""
    if target := os.environ.get(variable):
        with open(target, "a", encoding="utf-8", newline="\n") as file:
            file.write(text)


def classify(repo: str, base: str, head: str, consumer: str) -> int:
    """Report the deciding code's changes and the real drift verdict."""
    base, head, consumer = (commit_id(repo, label, value) for label, value in
                            (("base", base), ("head", head), ("consumer", consumer)))
    merge = merge_commit(repo, base, head)
    changes = gate_changes(repo, base, head, merge)
    permitted = drift_permitted(repo, consumer, merge)
    drift = ("NOT drifted: the rehearsal should run, and a skip would be wrong" if permitted
             else "drifted: skipping the rehearsal is right")
    lines = [
        "### Trusted drift gate",
        "",
        f"- Base `{base}`, head `{head}`",
        f"- Verdict of main's own checker: {drift}",
    ]
    if changes:
        lines += [
            f"- **{len(changes)} protected path(s) changed. The operator must review them and approve.**",
            f"- Review with `git diff {base}...{head} -- .github scripts '*.gitattributes'`",
            "", "```json", *(safe(path) for path in changes[:SHOWN]), "```",
        ]
        if len(changes) > SHOWN:
            lines.append(f"{len(changes) - SHOWN} more not shown.")
    else:
        lines.append("- No protected path changed, so the pull request decided with main's code.")
    lines.append("- This is not a rehearsal pass and not qualification evidence.")
    print("\n".join(lines))
    _write("GITHUB_STEP_SUMMARY", "\n".join(lines) + "\n")
    _write("GITHUB_OUTPUT", f"gate_changed={'true' if changes else 'false'}\n")
    return 0


def approved(history: object, environment: str) -> bool:
    """Return whether a person approved ``environment`` in this run and nobody rejected it."""
    if not isinstance(history, list):
        raise GateError("the review history of this run is unreadable")
    states: list[str] = []
    try:
        for review in history:
            if any(item["name"] == environment for item in review["environments"]):
                states.append(str(review["state"]))
    except (KeyError, TypeError) as error:
        raise GateError("the review history of this run is unreadable") from error
    return "approved" in states and "rejected" not in states


def review_history(path: str) -> object:
    """Return the parsed review history; a missing or malformed file is no approval."""
    try:
        return json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as error:
        raise GateError("the review history of this run is missing or unreadable") from error


def decide(classify_result: str, gate_changed: str, approval_result: str,
           history: object, environment: str) -> bool:
    """Pass only an unchanged gate, or a changed one with a recorded approval.

    The job result alone is not enough: a job whose environment is missing gets a new one without
    protection and succeeds at once. Only the review history shows that somebody approved.
    """
    if classify_result != "success":
        return False
    if gate_changed == "false":
        return approval_result == "skipped"
    return (gate_changed == "true" and approval_result == "success"
            and approved(history, environment))


def main(argv: Sequence[str]) -> int:
    """Run one command; an error is reported and never passes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    first = commands.add_parser("classify")
    first.add_argument("--repo", default=".")
    for name in ("base", "head", "consumer"):
        first.add_argument(f"--{name}", required=True)
    last = commands.add_parser("decide")
    last.add_argument("--approvals", required=True)
    last.add_argument("--environment", required=True)
    args = parser.parse_args(argv[1:])
    try:
        if args.command == "classify":
            return classify(args.repo, args.base, args.head, args.consumer)
        results = tuple(os.environ.get(name, "") for name in
                        ("CLASSIFY_RESULT", "GATE_CHANGED", "APPROVAL_RESULT"))
        # Only this row of the table can turn on the history; every other is decided without it.
        needed = results == ("success", "true", "success")
        history = review_history(args.approvals) if needed else None
        passed = decide(*results, history, args.environment)
    except (GateError, OSError, ValueError) as error:
        reason = str(error) if isinstance(error, GateError) else type(error).__name__
        print(f"::error::Trusted drift gate: {reason}.")
        return 2
    if not passed:
        print("::error::Trusted drift gate: refused. The classification failed, or the deciding "
              "code changed without a recorded operator approval.")
        return 1
    print("Trusted drift gate passed. This is not a rehearsal pass and not qualification evidence.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
