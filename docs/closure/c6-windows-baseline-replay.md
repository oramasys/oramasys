# Native Windows C6 baseline replay and final approved limits

Run on the same RTX 3080 Windows host that produced
`tasks/c6_run/evidence-2026-11-15/`. Keep that directory and its receipts
immutable. This plan covers v2 C6 availability. The PT v1 C5a suspend/resume
rehearsal uses its own source, interpreter receipt, and output directory.

[November 15 PT timeline](https://github.com/diazMelgarejo/Perpetua-Tools/blob/01fd4c1f64d2dda4269fe7b932765f7383141f0b/.agent/memory/working/2026-11-15-qualification-enforcement-c6-and-synthesis-session.md#L6-L20)
· [Native NTFS evidence detail](https://github.com/diazMelgarejo/Perpetua-Tools/blob/01fd4c1f64d2dda4269fe7b932765f7383141f0b/.agent/memory/semantic/2026-11-15-c6-windows-owner-rights-native-ntfs-evidence.md)
· [PR #100 measured cells](https://github.com/oramasys/oramasys/pull/100)
· [Windows qualification handoff](c6-windows-handoff.md)

## 1. Freeze the archived inputs

On the host, inventory the retained JSON, samples, runtime/import receipts,
launch scripts and reports before preparing an execution. Keep paths, account
names, raw logs and the private manifest local. Hash retained source evidence
and record the source for every replay parameter.

| Input | What the retained project records establish |
| --- | --- |
| Native runtime | Windows 11 build 26200, PT venv CPython 3.13.14, SQLite 3.53.1, PyNaCl 1.6.2, cffi 2.1.1. Confirm SQLite source ID and executable, linked-library and dependency hashes against the archived runtime receipt. |
| Filesystem and identity | Local NTFS. Read back the execution identity class, temp/store volume, ACL expectations and relevant environment from the archive. Use a fresh private run root on the same volume. |
| Tier 1 | Three stdlib NTFS runs. WAL read-only lookup with 300 ms writer hold and 400 first-try outcomes per trial. Use the retained script bytes, launch arguments and controls. |
| Tier 2 | Import evidence named Oramasys `f33d809` and Phylax `2c11d15`. The three imports and the harness must work natively. Read the exact tree and dependency revisions from each archived receipt. |
| Tier 3 original | The pre-fix DACL refusal was recorded before measurement. Preserve the refusal as historical evidence. |
| Tier 3 measured | Post-OWNER RIGHTS fix. Control A with no refresh, then three serial candidates. Each candidate had 256 events, 8 senders, 2,400 sends total, separate refresh every 15 s, and 2 retries. Reported scheduled p95 was 139.2 ms for A and 138.4, 139.1, 136.3 ms for candidates 1–3. Recover the exact measured tree, harness and flags from the archive. |

The Windows handoff's configured workload uses a 0.2 s interval and 50 ms
retry pauses. Recover the actual values for **each** archived cell. Confirm
whether `--sends` is per sender in the archived harness. It is per sender in
the current harness, so eight senders and 2,400 total means `--sends 300`.
Check interval semantics, seed and fixture settings, startup/warm-up, refresh
mode, retry pause, scheduling model, dependency revisions and active policy.
Control B belongs to the full qualification plan. Add it separately when
approved. The retained November 15 measurement describes A plus three
candidates.

Before running, have the reviewer sign off on a manifest with one row per
cell. Include literal executable and argv locally, safe hashes in the shared
copy, and a disposition of `verified match`, `differs`, or `unknown` for each
input. A missing interpreter, dirty measured tree, different SQLite source,
or changed or unknown flags prevent an exact-replay claim. A current uv
3.13.18 candidate, any switched dependency or policy, or a different account
class must have a distinct label and manifest. Keep it separate from the
historical replay.

## 2. Collect the operator-directed unchanged baseline

The operator has directed this same-host replay. Proceed when the manifest
matches the archived inputs. Record the host, identity class, revisions,
interpreter, evidence destination, finite cell list and execution window.
If using Antigravity, the preflight agent reads the archive, the executor
owns the only run session, and the evidence reviewer checks the manifest
and original receipts. If an input cannot be verified, report what is
missing and leave that attempt unrun.

1. Preserve the archive and freeze a new private evidence directory. Keep
   grant serving off. Capture the runtime receipt and the isolation and
   filesystem facts before the workload.
2. Replay the archived Tier 1 and Tier 2 commands when the manifest supports
   them. Record any failed or incomplete step. Keep the historical DACL
   refusal as evidence. Use the archived passing, corrected Tier 3 inputs
   for the measured replay.
3. Run control A and candidates 1–3 serially, from the frozen command list.
   Original output filenames remain private and unchanged. Write new JSON,
   samples JSONL and stderr files separately for each attempt. Verify the
   sample count and population for each metric. Publish only a redacted
   readback.
4. Keep any separately directed current candidate comparison in its own
   manifest and receipt directory. Report differences in source, runtime,
   identity or filesystem. Do not fill missing archived flags with current
   defaults.
5. Report scheduled p95 and successful-send p95 separately for every cell.
   Scheduled latency includes queueing and failed outcomes. Successful-send
   latency measures actual start to completion among successful sends.
   Report scheduled p99, outcomes, refresh evidence, error bounds and
   the existing refusal, identity and isolation checks separately. Record
   missing evidence and all failed attempts.

## 3. Apply the final operator decision

The operator's December 15 decision is final. Native Windows scheduled p95
has a **150 ms soft target** and a **200 ms inclusive allowance**. Apply the
policy per cell, including the documented service-account context. The
operator decision gate is closed.

| Measured scheduled p95 | Evidence disposition |
| --- | --- |
| At or below 150 ms | Target met and within allowance |
| Above 150 ms through 200 ms | Target missed and within allowance. Record the size of the miss. |
| Above 200 ms, missing, or invalid | Budget breached or evidence incomplete. Hold qualification. |

The evidence reviewer records the manifest digest, UTC time, host alias,
execution context, per-cell values and classifications, and receipt hashes.
Antigravity applies the recorded decision and reports the evidence without
requesting ratification or replay authorization again. A budget breach
or incomplete evidence holds qualification. The December 15 successful-send
p95 decision uses the same Windows target and ceiling as a separate check.
Mac/POSIX p95 remains 60 ms. Scheduled p99 remains 250 ms.

Operator reconfirmation, 2026-12-16: native Windows uses 150 ms target and
200 ms inclusive ceiling uniformly, for both scheduled p95 and successful-send
p95, including the service-account context run. The 60 ms Windows
successful-send figure in the November 16 amendment is historical only and is
not applied to new runs.

The November 15 and 28 receipts retain the original criteria and verdicts.
Evaluating archived numbers against the current policy is a comparison,
with its own label. Real-host qualification, independent review, promotion,
and serving authorization remain separate gates.

[December 15 operator amendments in PT memory](https://github.com/diazMelgarejo/Perpetua-Tools/blob/6754e662dc4491cc9ab6ef3cc9e7889e8ceec5af/.agent/memory/semantic/DECISIONS.md#2026-12-15--c6-native-windows-scheduled-p95-budget-amendment)

## 4. Readback, 2026-12-16 replay

**Status: replay executed; every Tier 3 cell is within the 200 ms ceiling;
Tier 2 BLOCKED.** This readback compares a new run with today's limits. It does
not change the November receipts or verdicts, and it is not host
qualification.

| Item | Value |
| --- | --- |
| Run window (UTC) | 2026-12-15T22:57Z to 23:17Z, cells serial on one GPU |
| Host alias and context | Windows RTX 3080, Windows 11 build 10.0.26300, interactive operator logon, local NTFS, grant serving off |
| Trees | Oramasys `ff81c6dc7f48490652cdf38482dd961100235871`, Phylax `2c11d15820532f43e588a732f7b2b6509551a1f2`, both clean and isolated |
| Interpreter | Retained PT venv, CPython 3.13.14, SQLite 3.53.1, executable SHA-256 prefix `52b06c43` |
| Harness | `scripts/benchmark_revocation_availability.py`, SHA-256 `9af57b39ffde36b08b313a39c992d3ed6a4374b2154dae6e7fc1d5b9eece3b37` |
| Manifest | `MANIFEST.md` `413c00fb282291d215a9822741b0a67abfe063bdafd0e584aa1dca734fb82970`; `manifest.json` `dda0754d184f050befebc21b857109c3aa26185fbfc6c77ddff81829278ac872` |
| Manifest sign-off | `753d5afeb82a705aaa42e0ceb38f4938840cc0c6c19b42eb22189582ebfbf7cd` |
| Checker | `scripts/c6_latency_budget.py --platform windows-native` from `972ae8d3`, on result copies |

Tier 1 runs 1–3 passed (WAL read-only lookup, 400 first-try outcomes each,
no first-try failures). Tier 2 was not run: the archived import-check argv
was never saved, so an exact replay is impossible. The five pre-fix DACL
refusal cells remain historical evidence and were not rerun.

**Tier 2 for the 2026-12-16 run stays BLOCKED.** No argv is retro-filled for
it and none will be: the archived command was never saved, so the run cannot be
called an exact Tier 2 replay however the import check is reconstructed today.
Section 5 defines what future runs must capture.

| Cell | Scheduled p95 | Send p95 | Scheduled p99 | Outcomes of 2,400 | Disposition |
| --- | --- | --- | --- | --- | --- |
| Control A (no refresh) | 146.43 ms | 144.63 ms | 175.38 ms | 2,396 sent, 4 unavailable | Target met, within allowance |
| Candidate 1 | 154.97 ms | 152.36 ms | 185.31 ms | 2,400 sent | Target missed by 4.97 / 2.36 ms, within allowance |
| Candidate 2 | 155.68 ms | 152.40 ms | 194.21 ms | 2,400 sent | Target missed by 5.68 / 2.40 ms, within allowance |
| Candidate 3 | 153.75 ms | 151.06 ms | 184.40 ms | 2,400 sent | Target missed by 3.75 / 1.06 ms, within allowance |

The checker returned 0 for every cell (`within_budget=true`,
`qualifies_run=false`). Every scheduled p99 is under 250 ms. Each candidate
completed three refreshes with no failures; the slowest refresh took
308.52 ms. The p95 and p99 values were recomputed independently from the raw
sample files and match.

| Result receipt | SHA-256 | Samples SHA-256 prefix |
| --- | --- | --- |
| Control A | `4a710a2b2941bd80922da51115559bcd3b32e5fd89d1922d3a1feb863014f5e0` | `ac55ff92994a` |
| Candidate 1 | `b18026d59f2e93a16c1b5753374d4673595dd9149c1951f1acd0f371dfae8710` | `677a6c331854` |
| Candidate 2 | `831e6a0619ff8a5ba9e19ad096ab3ddc4d7ef0139f31b5a1372cacc83115bd96` | `a61fbb1e666b` |
| Candidate 3 | `6a6cf457b84eb26f67d5d433a05801c94f2aec0cb581325aaeb78ab14f9c8820` | `c982fad424a5` |

Points for the reviewer:

- Control A ended with 4 final errors in 2,400 sends (0.17%), above the
  handoff's 0.1% final-error line. The latency checker does not test that line.
- The first control A launch aborted in the PowerShell wrapper before Python
  exited. Its empty output files were kept, and the cell was rerun as a
  separate attempt.
- `ff81c6dc` is inferred from the OWNER RIGHTS fix as the November measured
  tree; no archived receipt names it. The Tier 2 receipt named another head.
- Every cell measured about 15 ms slower than on November 15 (136–139 ms).

Raw outputs, logs, samples and the private manifest stay on the host. Still
open: the service-account run, Control B, real-host qualification,
independent review, promotion and serving authorization.

## 5. Archived-argv contract (applies to runs after 2026-12-16)

The 2026-12-16 replay could not run Tier 2 because the November argv was not
archived. From the next run on, every cell (Tier 1, Tier 2, Tier 3, controls)
must leave an argv record that a reviewer can recompute and compare. Nothing
here changes the December 16 disposition or any budget.

**What is captured.** The launcher writes one `<cell-id>.argv.json` before it
starts the child, so a crash or abort cannot lose it. Fields:

| Field | Content |
| --- | --- |
| `schema` | `c6-argv-v1` |
| `cell_id` | The manifest row id, for example `tier2-import-check` |
| `orig_argv` | JSON array of strings: the interpreter and every flag exactly as launched, in order (`sys.orig_argv` form, so `-I` and similar interpreter flags are kept). Inline `-c` code is one element of this array, verbatim. |
| `script_sha256` | SHA-256 of the launched script, whatever its suffix, and of any other `.py` file named in `orig_argv`, keyed by element index. For inline `-c` code the code is already inside `orig_argv`; prefer a saved script file for Tier 2 so it can be hashed and diffed. |
| `env_delta` | Names only, never values: variables set, unset or overridden for the child (for example `ORAMA_GRANT_SERVING` unset, `PYTHONPATH` set). |
| `cwd_class` | A label such as `oramasys-clone`, not a path |
| `launched_utc` | UTC timestamp |

**Format and hash.** `orig_argv` is serialised as canonical JSON: UTF-8, no
ASCII escaping, separators `,` and `:`, no whitespace. `argv_sha256` is the
SHA-256 of those bytes. A one-line Python check is
`hashlib.sha256(json.dumps(a, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()`.

**Where it is hashed.**

1. The launcher computes `argv_sha256` and stores it in the private
   `<cell-id>.argv.json` and in the private manifest row.
2. For Tier 3 cells the harness also writes `invocation.orig_argv` and
   `invocation.argv_sha256` into its own result receipt (top-level key
   `invocation`, same algorithm). The launcher record and the receipt must
   carry the same digest; a mismatch is `differs`.
3. The shared copy carries digests only. Private paths, account names and the
   literal argv stay on the host.

**How a reviewer compares.**

- Within one run, recompute the digest from the private `orig_argv`, then
  compare it to the manifest row and, for Tier 3, to the receipt. Any
  difference is `differs`.
- Across two runs, replace each per-run path with a fixed placeholder
  (`<python>`, `<oramasys-root>`, `<evidence-out>` for each output file, and so on) in
  both argv arrays, recompute a `normalized_argv_sha256`, and compare those. The
  placeholder map is part of the private manifest and is reviewed once. The
  workload flags (`--events`, `--senders`, `--sends`, `--send-interval`,
  `--refresh-interval`, `--refresher`, `--retries`) must match literally, not
  through a placeholder.
- A missing record, an element that cannot be explained by the placeholder map,
  or an `orig_argv` that omits interpreter flags is `unknown`, which blocks an
  exact-replay claim for that cell.

**What this does not do.** It does not make the November 15 Tier 2 cell
replayable, because that argv does not exist. A new Tier 2 run with a captured
argv is a fresh baseline with its own label and manifest. It may be compared
with the November outcomes but never called a replay of them.

## 6. 2026-12-16 interactive-user evidence (not qualification)

These cells were run on 2026-12-16 (UTC) in the interactive operator logon
context, under the section 5 archived-argv contract. Nothing here qualifies the
host, changes a budget, or changes any earlier disposition. The raw outputs and
the private manifests stay on the host. Both private evidence folders were
verified file by file against their own `SHA256SUMS`: every listed file matched.

**What this closes, for the interactive context only.** The review named two
gaps in Tier 2: the archived command was missing, and the measured revision was
inferred. Tier 2 now has an archived argv (below), and its receipt names the
measured revision. The section 4 statement that Tier 2 for the 2026-12-16
replay stays BLOCKED is unchanged: this is a fresh baseline with its own
label, not a replay of the November cell, and it was run in a different
context than the service-account run still owed.

### Tier 2 import check (cell `tier2-import-check`)

| Item | Value |
| --- | --- |
| Result | rc `0`, `all_ok` true, stderr empty |
| Imports (all `ok`) | `phylax.revocation_publication`, `phylax.dispatch_retention`, `phylax.platform_fs`, `orama.graph.private_store`, `benchmark_revocation_availability` |
| Isolated flag | true (launched with `-I`; roots added explicitly by the saved script) |
| Oramasys tree | `97ee0d94013f259f6c2e1c558392fce67d91e022`, clean (an ancestor of this PR's head; later commits touch only a budget-proposal doc and a test file) |
| Phylax tree | `2c11d15820532f43e588a732f7b2b6509551a1f2`, clean |
| Python / SQLite | CPython 3.13.14 / SQLite 3.53.1 |
| `argv_sha256` | `6d0ed6d6a2f817309e2d0a6f8c1b493612871c8e1d506aa78dcdc62ae4569b4d` (recomputed from the archived `orig_argv` by the section 5 rule; matches) |
| Import-check script SHA-256 | `92662f399bc333dd368a3200c0aa4b469b50f0952962a9676c998749abafbb39` (matches the `script_sha256` in the argv record) |
| Evidence `SHA256SUMS` SHA-256 | `c289a87fd4a86574ef06c1e2036da20ffc15ca09199805bd9712ffeaf0b9516a` |

### Control A, interactive user (Tier 3 cell, not Tier 2)

The cell label contains "tier2" only because the run folder followed the task
name. It is a Tier 3 control A cell. Same trees, interpreter and runtime as
above; non-elevated token at medium integrity; grant serving off. The host was
not idle (other desktop processes ran) and was not controlled.

| Item | Value |
| --- | --- |
| Attempt 1, `controlA-tier2` | rc `1`: launched with `-I`, `c6_runtime` not importable. Failed by design of that argv, kept unchanged, not evaluated. `argv_sha256` `77c17c74e7122dbdb4864e6655e2922583d28d81f7457e44ce7d48aced0adf9a` |
| Attempt 2, `controlA-tier2-b` (evaluated) | rc `0`, no `-I`. `argv_sha256` `2ec8b8d0b1240dc7555e0f6d5942cbae07c28b419d63e23d07037707befee40d` |
| Digest agreement | The launcher record, the recomputed value and the receipt `invocation.argv_sha256` are identical for attempt 2 |
| Harness script SHA-256 (as checked out on the Windows host, CRLF line endings) | `df6e8f6b9e5fc8146ea7a748769877682bf9e58bc0a561a415c223c97fe89b48` |
| Samples | 2,400 raw samples, all 2,400 ended `sent` |
| Final errors | 0 of 2,400 (receipt upper 95% bound 0.125%, which assumes independent trials) |
| First-try outcomes | 1 unavailable (`approval_verifier_unavailable`), recovered by retry; the cache transaction recorded one `SQLITE_BUSY` |
| Scheduled p95 / p99 | 151.97 ms / 177.30 ms (nearest-rank, recomputed from the raw samples; matches the receipt) |
| Send p95 | 150.42 ms (recomputed; matches the receipt) |
| Checker | `scripts/c6_latency_budget.py --platform windows-native` on a copy of the receipt: rc `0`, `within_budget` true, `qualifies_run` false |
| Evidence `SHA256SUMS` SHA-256 | `8400c66997c02de22bbd34f1a9e20022547629bbe356c158ff1ba79382652b44` |

Scheduled p95 and send p95 are above the 150 ms targets by 1.97 ms and
0.42 ms, inside the 200 ms ceiling, as in the section 4 allowance.

### What remains open

- The November 15 control A recorded 4 final errors in 2,400 sends, above the
  0.1% final-error line. This run shows 0 of 2,400, in a different context
  and as a single sample, so it neither replaces nor explains the November
  figure. The November count must be re-measured in the service-account run.
- Still open and unchanged: the service-account run, Control B, real-host
  qualification, independent review, promotion and serving authorization.

## 7. 2026-12-23 rehearsal of the service-account cells (not service-account evidence)

The cell set prepared for the service-account run was rehearsed on 2026-12-23
(UTC) in the interactive operator logon. Two separate rehearsals checked the
launcher, the driver and the result collector. The Tier 3 cell labels say
"service-account" because the rehearsal used the same driver, but **no cell here ran as
the service account**. These results qualify nothing and do not close the
service-account run.

Trees: Oramasys `f53bd7ae5ce52b59f7500295f7713b1a145fa5e2` and Phylax
`2c11d15820532f43e588a732f7b2b6509551a1f2`, both fresh clean clones. Runtime:
CPython 3.13.14, SQLite 3.53.1, normal process priority. The host was in use
and was not controlled.

| Cell | rc | `argv_sha256` |
| --- | --- | --- |
| `tier1-run1` | 0 | `b1ee8e9efd92c2611d52f569662013340af8deb0cfb52dcd7d563e4edb75e7a6` |
| `tier1-run2` | 0 | `ef07e5468a63621d206051eb05773795bc7131d08525a0a5de21e1741dd3bbfd` |
| `tier1-run3` | 0 | `6f52874125ae2746ac98b4620386e82b6f81ac2001004785f73b179c6058ef6c` |
| `tier2-import-check` | 0 | `ca709a71286716a9de85992ec77ddb0d226ffd52cb152ac83696e09c53103ae1` |
| `controlA` | 0 | `e6c972346f9a7e8cec88d55af4306f18f18212f4fd6128e0521c276bd09e843e` |
| `controlB` | 0 | `39910c33b36876f54d774f31ea43574bd27ac59d5569ef34f801e19427550321` |

For every cell the recorded and recomputed argv digests agree. For both
controls the receipt digest agrees as well.

| Measure | Control A (8 senders, no refresh) | Control B (1 sender, refresh every 15 s) |
| --- | --- | --- |
| Sends that ended `sent` | 2,399 of 2,400 | 300 of 300 |
| Final errors | 1 (`approval_verifier_unavailable`), rate 0.042%, upper 95% bound 0.198% | 0, upper 95% bound 0.994% |
| Scheduled p95 / p99 | 143.50 ms / 173.39 ms | 10.48 ms / 28.06 ms |
| Send p95 | 140.62 ms | 9.38 ms |
| Checker (`--platform windows-native`) | rc 0, `within_budget` true, `qualifies_run` false | rc 0 |

The upper bounds assume independent trials. Candidates 1 to 3 were not
rehearsed. `tests/windows` gave 44 passed and 3 skipped in both rehearsals; the
skips are the missing `SeRestorePrivilege`, a token whose default owner already
equals the user, and the unsupplied foreign-owner fixture.

Evidence `SHA256SUMS` SHA-256 digests, each list verified file by file:
`0a523745be18439b9d49601e70b06f32d789f5a927a05a583b4ca1a7d2b6ca00` (Tier 1, Tier 2, control A) and
`968aac14d608ab7f4b1bf2736c2ae67099559159e84febb1f6f8da9432878e13` (control B, with its own Tier 2 check).

## 8. 2026-12-23/24 service-account run (evidence, not qualification)

The cell set ran on native Windows from 2026-12-23 23:45 to 2026-12-24 00:00
(UTC) as the dedicated service account: a batch logon started by a scheduled
task, with a non-administrator token at medium integrity and normal process
priority. The operator approved the inputs on 2026-12-24, with Control B
added, and started the run. Serving stayed off. This records results; it
qualifies nothing and is not a qualification sign-off.

Trees: Oramasys `f53bd7ae5ce52b59f7500295f7713b1a145fa5e2` and Phylax
`2c11d15820532f43e588a732f7b2b6509551a1f2`, fresh clean clones. Runtime: CPython
3.13.14, SQLite 3.53.1. Harness SHA-256 as checked out (CRLF):
`df6e8f6b9e5fc8146ea7a748769877682bf9e58bc0a561a415c223c97fe89b48`.

### Tier 3 results

| Cell | Ended `sent` | First-try unavailable | Scheduled p95 | Send p95 | Scheduled p99 |
| --- | --- | --- | --- | --- | --- |
| Control A | 2,400 of 2,400 | 1 | 157.18 ms | 155.44 ms | 180.57 ms |
| Control B | 300 of 300 | 0 | 11.75 ms | 9.81 ms | 37.01 ms |
| Candidate 1 | 2,400 of 2,400 | 3 | 156.69 ms | 154.21 ms | 180.19 ms |
| Candidate 2 | 2,400 of 2,400 | 2 | 161.36 ms | 158.68 ms | 189.39 ms |
| Candidate 3 | 2,400 of 2,400 | 2 | 155.26 ms | 152.55 ms | 187.55 ms |

- **Budget.** Control A and all three candidates miss the 150 ms p95 target for
  both measures and stay inside the 200 ms inclusive ceiling. Control B meets
  the target. Every scheduled p99 is under 250 ms. The checker returned rc 0,
  `within_budget` true and `qualifies_run` false for every cell.
- **Final errors.** None in any cell. The upper 95% bound is 0.125% for each
  2,400-send cell and 0.994% for Control B, assuming independent trials.
- **First-try failures.** All eight were `SQLITE_BUSY` lookups that failed
  closed and recovered on retry. All refreshes succeeded.
- **November final errors.** The November 15 control A recorded 4 final errors
  in 2,400 sends. This run is the re-measurement section 6 asked for: 0 of
  2,400. One sample does not explain the November figure. The 0.125% upper bound
  is still above the 0.1% final-error line.

### Other cells

- **Tier 1** ran three times, rc 0 each.
- **Tier 2 import check** returned rc 0 with all five imports `ok`. It is a new
  baseline with its own argv, not a replay of the November cell.
- **`tests/windows`** gave 44 passed and 3 skipped: the token lacks
  `SeRestorePrivilege`, the token's default owner already equals the user, and
  the foreign-owner fixture was not supplied.

### Digests

The recorded and recomputed argv digests agree for all nine cells. The receipt
digest also agrees for the five Tier 3 cells.

| Cell | `argv_sha256` |
| --- | --- |
| `tier1-run1` | `369d3b956ee6e11e385985f4fbc66574a7a1e1c289f57642952d0505cf0f644c` |
| `tier1-run2` | `4f4c667e15ce565fdd518b0b545ec21f8fc1056dc1f8a1b5f977e88f6403dae8` |
| `tier1-run3` | `f1c476e4bbbc799d543cdbfba58c35caf334e2919ab4a2d9ecf64ce67933f826` |
| `tier2-import-check` | `5aefa446bd2dde25bfc5aee64ac5fc4b7824f86ca2991b43357775e27e95f0c8` |
| `controlA` | `94cfd968a7c1a4c0401239837633e738d777770ee1bc36b7227c15e0543bcf9a` |
| `controlB` | `19e1c5dc3c61804fcbc76eea6ec3f556e488e8d55e18f712233f030bf7cc4991` |
| `candidate1` | `a6616c76b1382bf8b6b20702f67f19c6112e35bdae69b1096c13ddf8e1a3f6ea` |
| `candidate2` | `e984157b741f79feca5cc5df3ebd6d8f51f0da43db280c50a9a10441e97a1bef` |
| `candidate3` | `150e6333aa874389032ae3b333be582c640cc90440cdbc21fa8a544feca693ae` |
| Private manifest | SHA-256 `225a25e4250ee47a72a47ee135541cd3edfcf5a5028072f5c66a6b7de7017910` |
| Evidence `SHA256SUMS` | SHA-256 `bd57e382da5326395260180a71c02ff915d2080acede25388a69f49dcde35852`, all 113 files verified |

### Earlier attempts on the same day

1. The first stopped before the task ran. No cell was launched.
2. The second completed Tier 1 (rc 0, three times). Tier 2 and all five Tier 3
   cells returned rc 1 before measuring, because the account could not read
   the environment's crypto extension, and `tests/windows` did not run. Those
   cells are `unknown`. The attempt is kept unchanged; its `SHA256SUMS`
   SHA-256 is `99968d05a43866c34f3eea9cd6775bf8d947e242abfc3610e54d4da926f6a179`.

The successful run used a byte copy of the same Python environment in its own
source folder. The version, SQLite and launcher hash match the approved input.

### Storage location was not recorded

The benchmark creates its databases in the account's default temporary directory.
This run neither pinned nor recorded that directory, so its evidence does not show
that the Tier 3 databases were on the approved volume. Tier 1 used an explicit
directory inside the run root. The command card now pins and checks the temporary
directory before any cell, and the next run must do so.

### Operator disposition, 2026-12-24

The operator accepted the 152-161 ms p95 results of this run as within the
200 ms inclusive ceiling, and asked for the latency to be improved as well. The
150 ms target is unchanged. This acceptance is not a host qualification.

### What remains open

- Real-host qualification, independent review, promotion and serving authorization.
- The benchmark does not record where it created its databases. The preflight
  check runs once, so a later cell could still fall back to another directory
  if the pinned one stopped accepting writes. A small follow-up should make the
  harness use the pinned directory or fail, and record that in the receipt.

## 9. 2026-12-24 cause of the Windows latency (diagnostic, not evidence for a budget)

Short profiling runs as the interactive user, at the control A shape (8 senders,
0.2 s interval, 256 events), 40 to 60 sends per sender, on the section 8 trees'
adapter and Phylax source. Each variant was patched in from a scratch script. No
repository code changed, and each variant ran once.

| Variant | Refresh | Scheduled p95 | Scheduled p99 | First-try unavailable |
| --- | --- | --- | --- | --- |
| One sender, unchanged | none | 9.78 ms | 11.14 ms | 0 of 60 |
| Unchanged | none | 139.27 ms | 169.40 ms | 0 of 480 |
| 1 ms Windows timer resolution only | none | 35.84 ms | 41.64 ms | 0 of 480 |
| WAL cache only | none | 64.67 ms | 78.14 ms | 0 of 480 |
| In-process queue, write transaction only | none | 88.83 ms | 125.57 ms | 0 of 480 |
| In-process queue, prewarm read and write | none | 30.35 ms | 33.21 ms | 0 of 320 |
| Same queue plus 1 ms timer | none | 31.35 ms | 35.93 ms | 0 of 320 |
| Unchanged | every 2 s | 124.02 ms | 152.16 ms | 0 of 320 |
| In-process queue, prewarm read and write | every 2 s | 38.12 ms | 49.53 ms | 0 of 320 |

- **Cause.** The senders share one cache database, and all eight start on the
  same tick. A sender that finds the cache locked waits in SQLite's busy
  handler, which sleeps and polls. At the default Windows timer resolution
  a short sleep lasts far longer than requested, so the lock sits idle between
  senders. In section 8's control A, sends in a burst finish about 18 ms apart,
  while one uncontended send takes about 7 ms.
- **Not the cause.** The durable commit takes about 2 ms uncontended. Lookups
  already use one clock transaction, so the Tier 1 two-transaction pattern does
  not describe the current adapter.
- **Candidate for review.** A bounded, fair, in-process queue per cache file,
  held for the prewarm read and for the write transaction, never for a replay.
  `BEGIN IMMEDIATE`, `synchronous=FULL`, the rollback journal and the durable
  clock would stay as they are. The queue wait would count against the
  existing 100 ms limit, so a lookup would still fail closed. Separate processes would
  still poll.
- **Gate.** The runbook requires review of a measured design before lock
  ordering changes. If accepted, the change needs its own pull request, tests
  and a new service-account run; sections 7 and 8 describe the current code only.
