# Trusted drift gate for the effect rehearsal

Status: draft for adversarial review, 2026-12-26 UTC. Not active. Nothing here approves a merge,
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
| F8 | A job that names an environment that does not exist creates it, without protection | From memory; must be guarded |
| F9 | `python scripts/x.py` puts `scripts/` first on the import path, and `python -c` puts the current folder first. A pull request can add `scripts/json.py` or a root `json.py` and replace a standard module | Python docs |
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
- `permissions: contents: read, actions: read`. No secrets. No caches. `persist-credentials: false`.
- Concurrency per pull request; a newer head cancels the older run.

### 3.2 Jobs

1. **`classify`** checks out `github.sha` (the tip of `main`) with full history, fetches
   `refs/pull/<number>/head` as objects, and requires it to equal the event's head. It runs
   `main`'s `scripts/trusted_drift_gate.py`, which:
   - builds the merge of the base tip and the head with `git merge-tree --write-tree`, without a
     checkout. A conflict is an error;
   - lists the paths that differ between the base and that merge, and marks the protected ones;
   - runs `main`'s drift checker on the frozen consumer and the merge;
   - prints both verdicts and writes `gate_changed=true|false`.
   If `gate_changed` is true it also asks the API whether the environment has at least one required
   reviewer, and fails if not (F8).
2. **`operator-approval`** runs only if `gate_changed` is true. It uses the environment
   `trusted-gate-change`, so it waits for the operator. It runs no pull request code.
3. **`trusted-drift-gate`** is the required check. It has `if: always()` and fails unless `classify`
   succeeded and either nothing protected changed and the approval was skipped, or something
   changed and the approval succeeded (F5).

### 3.3 Protected paths

`.github/`, `scripts/`, and any `.gitattributes` file. The effect workflow also runs every Python
script and one-line program in the freeze gate with `python -I`, so a root file can no longer
replace a standard module (F9). With `-I`, `scripts/` is not on the path either; the checker is a
single file and needs nothing from it.

### 3.4 Untrusted text

File names come from the pull request and may hold newlines or workflow commands. They are printed
only as ASCII JSON, with `#` and `:` escaped. They never reach a shell, a step output or an
expression.

### 3.5 Results

| Deciding code | Real verdict | Result |
| --- | --- | --- |
| Unchanged | allowed or refused | Green; the pull request's own decision used `main`'s code |
| Changed | allowed | Waits for the operator; the summary says a skip would be wrong |
| Changed | refused | Waits for the operator; the summary says a skip is right |
| Any | no clear verdict, merge conflict, head moved | Red |

## 4. Tests

- Script, with real repositories: unchanged; changed workflow; changed or added script;
  `.gitattributes`; deletion and rename of a protected file; conflict; missing commit; names with a
  newline, `::` and `##[`; the base checker is used even when the head replaces it.
- Workflow: event, types and base branch; permissions; no secret; no step that checks out or runs
  the pull request; the final job's truth table, run with its own shell script; the environment
  guard for a missing environment, one without reviewers, and an API error; the frozen consumer id
  equals the one in the effect workflow.
- Effect workflow: a root `json.py` and `scripts/json.py` no longer change the decision.

## 5. Rollout (operator)

Order matters. Until step 5 the gate has no effect on merging.

1. Merge the pull request that adds it. The gate cannot judge its own arrival.
2. Create the environment `trusted-gate-change` with the operator as required reviewer. Leave
   "prevent self-review" off, because there is one collaborator.
3. Add an Actions event policy that allows `pull_request_target` for this one workflow file.
4. Open three throwaway pull requests: a harmless one, one that changes the checker, one that adds
   `scripts/json.py`. Expect green, waiting, waiting.
5. Add `trusted-drift-gate` to the ruleset's required checks, with GitHub Actions as its source.

Rollback: remove the required check first, then the event policy, then the file. In any other order
open pull requests stay blocked.

## 6. Known limits

- A pull request can add its own workflow with a job named `trusted-drift-gate`. The source is also
  GitHub Actions, so the ruleset cannot tell them apart. That change is itself protected, so the
  real gate waits for approval. How GitHub resolves two checks with one name is unverified. A
  separate GitHub App as the source would close this.
- Approval is by account. Any tool that holds the operator's token can approve.
- The gate does not require that a permitted rehearsal passed. Today every rehearsal is refused
  (F10). A new frozen consumer needs that as its own required check.
- `strict` status checks are off, so the verdict describes the base tip at the time of the run.
