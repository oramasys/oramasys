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
