# Windows service-account C6 run: operator command card

One page for the run that is still open after the 2026-12-16 interactive
replay: native Windows C6 in the service-account context. It restates
procedure only. Limits, qualification and approvals live in
[the baseline replay plan](c6-windows-baseline-replay.md),
[the Windows handoff](c6-windows-handoff.md) and the
[runbook](c6-qualification-runbook.md). Serving stays off. Nothing here
qualifies a host.

Placeholders: `<service-account>` (local-only identity), `<windows-host>`,
`<oramasys-root>` (clean checkout at the manifest revision),
`<phylax-root>`, `<python>` (the serving interpreter named in the manifest),
`<run-root>` (fresh private directory on the local NTFS volume, owned by the
service account), `<evidence-out>` (inside `<run-root>`). Keep real values in
the private manifest, never in shared text.

## 0. Before you start

1. A signed-off private manifest exists with one row per cell and a
   `verified match`, `differs` or `unknown` disposition per input.
2. `<oramasys-root>` and `<phylax-root>` are clean and at the manifest
   revisions. `ORAMA_GRANT_SERVING` is unset.
3. `<run-root>` is new, on a local NTFS volume, not a network share or sync
   folder, and not inside the archive. The archive stays read-only.
4. Open a PowerShell session as `<service-account>` by the method your
   operator procedure approves. Do not use `runas` credentials that are
   typed into a script.
5. Grant access by account SID, or by `<computer>\<account>`. Windows `icacls`
   rejects the `.\<account>` form ("No mapping between account names and
   security IDs was done") and grants nothing, so check its exit code.
6. Give the account a private byte copy of the approved Python environment, not
   a grant on a developer's one. Package files installed by `uv` can be hard
   links with protected access lists: a folder grant does not reach them, and
   changing them affects every project that shares the link. Confirm that the
   copy has the approved version and launcher hash, and that `nacl.bindings`
   imports as the account, before the first cell.
7. If a scheduled task supplies the session, set the task priority to 4
   (normal). The Task Scheduler default of 7 is below normal and would distort
   the latency cells. Record the process priority with the run context.

## 1. Pin temporary storage, then record the execution context

The benchmark creates its SQLite databases in the directory named by `--work-dir`,
not beside `--samples-jsonl`. Every Tier 3 command below names `<run-root>\tmp`.
The benchmark stops if it cannot write there and records the directory in its
receipt. Pin Python's temporary directory to the same place, so that nothing else
uses another volume. In the same session that launches the cells:

```powershell
$RunTmp = "<run-root>\tmp"
New-Item -ItemType Directory -Path $RunTmp -ErrorAction Stop | Out-Null
icacls.exe $RunTmp   # only the entries inherited from the private <run-root>
$env:TMPDIR = $null  # Python reads TMPDIR before TEMP and TMP
$env:TEMP = $RunTmp
$env:TMP = $RunTmp
$Seen = & "<python>" -I -c "import tempfile; print(tempfile.gettempdir())"
if ($LASTEXITCODE -ne 0 -or $Seen -ne $RunTmp) { throw "Python uses another temporary directory. Stop." }
"temp_class=run-root" | Out-File "<evidence-out>\context-temp.txt" -Encoding utf8
```

Python falls back to another directory without an error when it cannot write to
the one selected, so do not skip the comparison. The launcher in section 2
records the names of these variables, not their values.

```powershell
$env:ORAMA_GRANT_SERVING = $null
whoami /user /groups | Out-File "<evidence-out>\context-whoami.txt" -Encoding utf8
& "<python>" -I "<oramasys-root>\scripts\c6_runtime.py" | Out-File "<evidence-out>\runtime-receipt.json" -Encoding utf8
```

Keep both files private. Share only a class label (for example
"service account, non-elevated") and hashes.

## 2. Launch every cell through one launcher that saves argv first

Save once as `<run-root>\launch_cell.py`. It writes the argv record before the
child starts and runs the child without a PowerShell wrapper, so a stderr line
cannot abort the cell (the first 2026-12-16 control A launch died that way).

```python
import hashlib, json, os, subprocess, sys, datetime
cell, out_dir, *argv = sys.argv[1:]          # argv = full child command
at = 1                                       # the launched script: first argument after these flags
while argv[at:] and argv[at] in ("-I", "-B", "-u"):
    at += 1
if not argv[at:] or (argv[at] != "-c" and not os.path.isfile(argv[at])):
    sys.exit("launch_cell: no script file or -c after the interpreter flags")
UNSET, SET = ["ORAMA_GRANT_SERVING", "TMPDIR"], ["PYTHONPATH", "TEMP", "TMP"]
env = {k: v for k, v in os.environ.items() if k not in UNSET}
if not all(env.get(k) for k in SET):
    sys.exit("launch_cell: set " + ", ".join(SET) + " first")
scripts = [i for i, a in enumerate(argv) if i and os.path.isfile(a) and (i == at or a.lower().endswith(".py"))]
canon = json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
record = {"schema": "c6-argv-v1", "cell_id": cell, "orig_argv": argv,
          "argv_sha256": hashlib.sha256(canon).hexdigest(),
          "script_sha256": {str(i): hashlib.sha256(open(argv[i], "rb").read()).hexdigest() for i in scripts},
          "env_delta": {"unset": UNSET, "set": SET},
          "cwd_class": "oramasys-clone",
          "launched_utc": datetime.datetime.now(datetime.timezone.utc).isoformat()}
with open(os.path.join(out_dir, cell + ".argv.json"), "x", encoding="utf-8") as f:
    json.dump(record, f, indent=2)
with open(os.path.join(out_dir, cell + ".json"), "x", encoding="utf-8") as so, \
     open(os.path.join(out_dir, cell + ".err.txt"), "x", encoding="utf-8") as se:
    rc = subprocess.run(argv, stdout=so, stderr=se, env=env).returncode
with open(os.path.join(out_dir, cell + ".rc.txt"), "x", encoding="utf-8") as f:
    f.write(str(rc))
sys.exit(rc)
```

Run it from `<oramasys-root>` with `PYTHONPATH` set to the checkouts named in
the manifest. Every output file uses exclusive create, so a rerun needs a new
cell id. A Tier 3 rerun also needs a new `--samples-jsonl` path, because the
harness refuses a samples file that already exists. Never overwrite, move or
delete the files of a failed attempt.

The launcher hashes the launched script whatever its suffix, and any other
`.py` file named in the command. It stops before the cell if there is no script,
if the command uses `-m`, whose code it could not hash, or if `PYTHONPATH`, `TEMP`
or `TMP` is missing. It removes `ORAMA_GRANT_SERVING` and `TMPDIR` itself.

## 3. Cells, serially, one at a time

Tier 1 (three runs, distinct cell ids). Take the experiment script path and
arguments from the manifest, not from memory.

```powershell
& "<python>" "<run-root>\launch_cell.py" tier1-run1 "<evidence-out>" "<python>" -I "<tier1-script>" "<tier1-volume-dir>"
```

Tier 2 (new baseline with captured argv, not a replay of November 15). Use a
saved script, not inline `-c`, so it can be hashed:

```powershell
& "<python>" "<run-root>\launch_cell.py" tier2-import-check "<evidence-out>" "<python>" -I "<tier2-script>"
```

Tier 3 control A, then candidates 1 to 3, with the workload fixed by the
manifest (`--senders 8 --sends 300 --send-interval 0.2 --retries 2
--refresher separate --events 256`):

```powershell
& "<python>" "<run-root>\launch_cell.py" controlA "<evidence-out>" "<python>" scripts/benchmark_revocation_availability.py --events 256 --retries 2 --refresher separate --senders 8 --sends 300 --send-interval 0.2 --refresh-interval 0 --work-dir "<run-root>\tmp" --label "control A service-account" --samples-jsonl "<evidence-out>\controlA.samples.jsonl"
& "<python>" "<run-root>\launch_cell.py" candidate1 "<evidence-out>" "<python>" scripts/benchmark_revocation_availability.py --events 256 --retries 2 --refresher separate --senders 8 --sends 300 --send-interval 0.2 --refresh-interval 15 --work-dir "<run-root>\tmp" --label "candidate 1 service-account" --samples-jsonl "<evidence-out>\candidate1.samples.jsonl"
```

Repeat the second form for `candidate2` and `candidate3`. Each run, and each
retry, needs its own cell id, label and `--samples-jsonl` path.

Control B is part of the full qualification plan and runs only if the manifest
lists it. The operator added it to the 2026-12-24 manifest. It uses one sender
with refresh, so its receipt holds 300 sends, not 2,400:

```powershell
& "<python>" "<run-root>\launch_cell.py" controlB "<evidence-out>" "<python>" scripts/benchmark_revocation_availability.py --events 256 --retries 2 --refresher separate --senders 1 --sends 300 --send-interval 0.2 --refresh-interval 15 --work-dir "<run-root>\tmp" --label "control B service-account" --samples-jsonl "<evidence-out>\controlB.samples.jsonl"
```

## 4. Check and compare

```powershell
& "<python>" "<oramasys-root>\scripts\c6_latency_budget.py" "<evidence-out>\controlA.json" --platform windows-native
```

Run the checker on a copy of each result, not on the original. For each Tier 3
cell, confirm the receipt's `invocation.argv_sha256` equals the launcher's
`argv_sha256`; a mismatch is `differs`. Confirm that `work_dir.requested` is true
and `work_dir.path` is the resolved `<run-root>\tmp`; otherwise the cell is `unknown`, because
it may have measured another volume. Recompute the sample count and the p95
and p99 values from the raw samples. Report scheduled and successful-send p95
separately, with outcomes, refresh results and final-error counts.

Judge both scheduled p95 and successful-send p95 against the same native
Windows budget: 150 ms target, 200 ms inclusive ceiling (operator decision,
reconfirmed 2026-12-16). Scheduled p99 limit is 250 ms.

Run the native adversarial and ownership tests as the same account:

```powershell
$env:PYTHONPATH = "<oramasys-root>\src"
& "<python>" -m pytest -q "<oramasys-root>\tests\windows" -rs
```

Report the pass and skip counts and every skip reason. Skips for an elevated
token owner or an unsupplied foreign-owner fixture are expected and must be
stated, not hidden.

## 5. Hand back

Share only: class labels, revisions, hashes (manifest, argv, receipt,
samples), per-cell numbers and dispositions, and pass or skip counts. Raw
outputs, argv records with paths, account names and host details stay in
`<run-root>`. A missing argv record, a dirty tree or an unexplained
difference leaves that cell `unknown` and blocks any exact-replay claim.
