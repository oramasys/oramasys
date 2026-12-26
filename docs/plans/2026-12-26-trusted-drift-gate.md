# Trusted drift gate for the effect rehearsal

Status: revision 1 after two adversarial reviews, 2026-12-26 UTC. Built, not active. Nothing here approves a merge,
a repository setting or a qualification.

## 1. Problem

`.github/workflows/final-producers-effect.yml` runs on `pull_request`. Its freeze gate asks
`scripts/check_harness_consumer_drift.py` whether the frozen consumer still covers the harness, and
skips the rehearsal if not. The workflow file, the checker and every module they import come from the
pull request. So a pull request can change any of them and skip the rehearsal without real drift.
Since `b858ffd` the warning says so, but nothing stops it.

Goal: a pull request to `main` cannot reach a green required check when it changed the code that
decides the skip, unless the operator approved that change with `main`'s own verdict in view.

Not goals: qualification evidence, deployment approval, or proof that a rehearsal passed.

## 2. Facts

| # | Fact | Source |
| --- | --- | --- |
| F1 | A `pull_request_target` run takes its workflow file and default checkout from the default branch, whatever the pull request's base | GitHub changelog 2025-11-07; docs |
| F2 | Since 2026-12-02 GitHub blocks that event by default in public repositories. An Actions event policy can allow it, limited to one workflow file | GitHub changelog 2026-12-02; REST docs |
| F3 | This repository is public, on the free plan, has no Actions policy, no environments, no forks and one collaborator | GitHub API, 2026-12-26 |
| F4 | `main` has a ruleset with 10 required checks, all bound to GitHub Actions as their source. No effect job is among them | GitHub API, 2026-12-26 |
| F5 | A skipped job counts as success for a required check. A job whose `needs` failed is skipped, so it may not block | GitHub docs |
| F6 | A required check that never reports stays pending and blocks the merge | GitHub docs |
| F7 | Environments with required reviewers work in public repositories on the free plan | GitHub docs |
| F8 | A job that names an environment that does not exist creates it, without protection | GitHub docs |
| F9 | `python scripts/x.py` puts `scripts/` first on the import path, and `python -c` puts the current folder first. A pull request can add `scripts/json.py` or a root `json.py` and replace a standard module. `python -I` prevents both | Tested, 2026-12-26 |
| F11 | A run's review history (`/actions/runs/<id>/approvals`) lists who approved which environment | GitHub REST docs |
| F12 | Required checks do not look at which workflow or event a job name comes from | GitHub docs |
| F10 | The real verdict today is a refusal: `main` has moved past the frozen consumer (33 runtime and 45 unclassified paths) | Checker run, 2026-12-26 |

## 3. Design

A second workflow, `.github/workflows/trusted-drift-gate.yml`, runs from `main` on
`pull_request_target`. It reads the pull request as git objects only.

If a pull request leaves the deciding code as it is on its base, its own skip decision was made by
`main`'s code and can be trusted. If it changes that code, the operator decides.

### 3.1 Trigger and permissions

- `pull_request_target`, `branches: [main]`, types `opened`, `synchronize`, `reopened` and
  `ready_for_review`. No path filter: a filtered workflow would leave a required check pending.
- Not `edited`. Review bots edit descriptions often, and each edit would cancel a pending approval.
  A pull request that is retargeted to `main` therefore has no result yet, which blocks it (F6).
  Closing and reopening it starts the gate.
- `permissions: contents: read`; the last job also gets `actions: read`. No secrets. No caches. `persist-credentials: false`.
- Concurrency per pull request; a newer head cancels the older run.

### 3.2 Jobs

1. **`classify`** checks out `github.sha` (the tip of `main`) with full history, fetches
   `refs/pull/<number>/head` as objects, and requires it to equal the event's head. It runs
   `main`'s `scripts/trusted_drift_gate.py`, which:
   - builds the merge of the base tip and the head with `git merge-tree --write-tree`, without a
     checkout, and wraps it in a commit, because the checker accepts only commits. A conflict is
     an error;
   - lists the protected paths that differ between the base and that merge, or between the merge
     base and the head. The second list keeps a green result true when `main` moves (L2);
   - runs `main`'s drift checker on the frozen consumer and the merge;
   - prints both verdicts and writes `gate_changed=true|false`.
2. **`operator-approval`** runs only if `gate_changed` is true. It uses the environment
   `trusted-gate-change`, so it waits for the operator. It runs no pull request code.
3. **`trusted-drift-gate`** is the required check. It has `if: always()` and fails unless `classify`
   succeeded and either nothing protected changed and the approval was skipped, or something
   changed, the approval job succeeded and the run's review history shows an approval (F5, F8,
   F11). An approval therefore counts only for its own run, with its own base and head.

   It asks for the review history only when `classify` succeeded and `gate_changed` is `true`, at
   most 3 times with 2 s and 4 s waits. A failed call leaves no file, and the script decides:

   | `classify` | `gate_changed` | `operator-approval` | History | Result |
   | --- | --- | --- | --- | --- |
   | success | `false` | skipped | not asked | green |
   | success | `true` | success | read; missing or unreadable is an error | green only if approved |
   | anything else | any | any | not read | red |

### 3.3 Protected paths

`.github/`, `scripts/`, and any `.gitattributes` file. The effect workflow also runs every Python
script and one-line program in the freeze gate with `python -I`, so a root file can no longer
replace a standard module on the pull request path (F9). With `-I`, `scripts/` is not on the path either; the checker is a
single file and needs nothing from it.

### 3.4 Untrusted text

File names come from the pull request and may hold newlines or workflow commands. They are printed
only as one-line ASCII JSON with `#`, `:`, backticks and angle brackets escaped, at most 50 of them.
They never reach a shell, a step output or an expression. Git's own error text is never printed.

### 3.5 Results

| Deciding code | Real verdict | Result |
| --- | --- | --- |
| Unchanged | allowed or refused | Green; the pull request's own decision, if its workflow ran, used `main`'s code |
| Changed | allowed | Waits for the operator; the summary says a skip would be wrong |
| Changed | refused | Waits for the operator; the summary says a skip is right |
| Any | no clear verdict, merge conflict, head moved | Red |

## 4. Tests

- Script, with real repositories: unchanged; changed workflow; changed or added script;
  `.gitattributes`; deletion and rename of a protected file; conflict; missing commit; names with a
  newline, `::` and `##[`; the base checker is used even when the head replaces it.
- Workflow: event, types and base branch; permissions; no secret; no step that checks out or runs
  the pull request; every combination of job results; a green approval job without a recorded
  approval; a missing or unreadable history; the classify and decide steps' own shell scripts,
  against a local remote and a fake `gh`;
  the frozen consumer id equals the one in the effect workflow.
- These cannot prove what GitHub's merge box does. Section 5, step 4 does that.
- Effect workflow: a root `json.py` and `scripts/json.py` no longer change the decision.

## 5. Rollout (operator)

Order matters. Until step 5 the gate has no effect on merging.

1. Merge the pull request that adds it, after a manual review. The gate cannot judge its own
   arrival. Then check that `main` holds this version of the checker, not the ancestry-based one.
2. Create the environment `trusted-gate-change` with the operator as required reviewer. Turn off
   "Allow administrators to bypass configured protection rules". Leave "Prevent self-review" off,
   because there is one collaborator.
3. Add an Actions event policy that allows `pull_request_target` for this one workflow file.
4. On throwaway pull requests that are never merged, look at the merge box for each case, with
   `trusted-drift-gate` required in a ruleset that covers only a test branch or, briefly, `main`:
   - a harmless change: green;
   - a changed checker, and an added `scripts/json.py`: waiting, then green after approval;
   - rejected approval, a new push while waiting, a cancelled and a repeated run: not green;
   - the environment deleted: red;
   - a pull request retargeted to `main`: blocked until it is closed and reopened;
   - **a pull request that adds its own workflow with a passing job named `trusted-drift-gate`:
     it must stay blocked while the real one waits.** If it does not, stop and use D1's App.
5. Only if every case holds, keep `trusted-drift-gate` in the ruleset for `main`.

Rollback: remove the required check first, then the event policy, then the file. In any other order
open pull requests stay blocked.

## 6. Known limits

- A pull request can add its own workflow with a job named `trusted-drift-gate`. The source is also
  GitHub Actions, so the ruleset cannot tell them apart. That change is itself protected, so the
  real gate waits for approval. How GitHub resolves two checks with one name is unverified. A
  separate GitHub App as the source would close this.
- Approval is by account. Any tool that holds the operator's token can approve or change the settings.
- The gate does not require that a permitted rehearsal passed. Today every rehearsal is refused
  (F10). A new frozen consumer needs that as its own required check.
- The shown drift verdict describes the base tip at the time of the run. The approval requirement
  does not depend on it.
- After a rejected approval the same run can no longer pass. Close and reopen the pull request.
- Every change under `scripts/` or `.github/` needs an approval, also an unrelated one.
- An outage of the review history API longer than the retries turns a protected pull request red.
  Rerun the job later. An ordinary pull request does not call that API, but every run still needs
  GitHub Actions and the checkout.

## Revision 1 (2026-12-26 UTC)

Two read-only reviewers attacked the draft: the Codex adversarial review and a plan review with
its own brief. Both ran on GPT-6.1-Terra at medium effort, so they are one model family; the
author's checks are the second. Contested claims were tested in throwaway repositories or read in
GitHub's documentation.

### Faults found and locked fixes

| # | Fault in the draft | Fix |
| --- | --- | --- |
| L1 | The checker accepts commits, and `merge-tree` gives a tree, so every pull request would fail. Reproduced | Wrap the tree in a commit |
| L2 | A green result could go stale: the head and `main` hold the same change, `main` reverts it, and the merge brings it back. Reproduced | Also compare the merge base with the head. Reviewers proposed strict up-to-date checks; this needs no rerun |
| L3 | The environment could be deleted between the check and the job, and the job would then pass | Drop the check beforehand; require a recorded approval for this run afterwards |
| L4 | Raw Git errors could carry hostile file names into the log | Print fixed messages only |
| L5 | Three happy-path trials prove little | The trial list in section 5, before enforcement |
| L6 | The operator could not see what to approve | The summary shows base, head, verdict, paths and a diff command |

Not adopted: `workflow_run`, because its jobs do not count as required checks; a narrower protected
list, because a later import could leave it.

### Open decisions for the operator (they block activation, not the code)

| # | Question | Recommendation |
| --- | --- | --- |
| D1 | If the same-name trial fails, report the result through a private GitHub App instead? | Yes. Since 2026-12-18 a workflow can get an App token without a stored key (public preview) |
| D2 | May agents keep using the account that approves and changes settings? | No. Give them their own account or a token without administration rights |
