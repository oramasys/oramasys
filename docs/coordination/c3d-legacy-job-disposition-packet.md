# C3d legacy-job disposition and rollback packet (DRAFT)

Status: draft decision packet for operator review. It records no decision and
grants no approval. Serving stays off; nothing here changes `ORAMA_GRANT_SERVING`,
the production Core pin, `ACTIVE-GENERATION.json` or any governed flag.
Every command is either read-only or explicitly marked **OPERATOR-RUN**. This
document was prepared without running anything against a real store.

Placeholders used below: `<store-db>` (controller database file),
`<store-dir>` (its directory), `<evidence-dir>` (operator evidence folder),
`<run-id>` (UTC timestamp chosen by the operator).

## 1. Sources and pins

| Item | Location | Pinned revision |
| --- | --- | --- |
| Doc 68 (controller satellite), section 9 "Repository Admission And Delivery Gates", delivery step 7: publish only after "security review, migration disposition for legacy jobs, and a rollback/operational runbook are accepted" | [`docs/v2/68-orchestrator-controller-satellite.md`](https://github.com/diazMelgarejo/orama-system/blob/6be0f2e9635ab57b79d44f4a83854e777233167d/docs/v2/68-orchestrator-controller-satellite.md) in `orama-system` | `6be0f2e9635ab57b79d44f4a83854e777233167d` |
| Operator review procedure (referenced, not restated here) | [`docs/v2/closure/c3d-operator-review-procedure-2026-11-06.md`](https://github.com/diazMelgarejo/orama-system/blob/6be0f2e9635ab57b79d44f4a83854e777233167d/docs/v2/closure/c3d-operator-review-procedure-2026-11-06.md) in `orama-system` | `6be0f2e9635ab57b79d44f4a83854e777233167d` (latest commit touching both files; identical at `orama-system` `origin/main` `7cbfa67878430e8538f3be0998ac4ec55cd91c4a` when checked) |
| Migration code | `src/orama/orchestrator_controller/migrations.py` | `oramasys/oramasys` `origin/main` `d620d1b0f32275cafbf949c9d96a5650aef37240` |
| Migration tests | `src/tests/orchestrator_controller/test_migrations.py` | same |
| Ledger and contract | `docs/architecture/orchestrator-controller-migration-ledger.md`, `docs/architecture/orchestrator-controller-claim-contract.md` (sections 10-12, IC-20) | same |

Note on the section reference: Doc 68 section 9 does not itself define the
disposition choices. It only makes an accepted legacy-job disposition and an
accepted rollback runbook a precondition for publishing. The choices below are
this packet's proposal; the operator review procedure (step 4) governs how the
operator accepts them. Doc 68 is not modified by this packet.

## 2. What a populated schema-1 store is

The controller store is a SQLite file. Migration 1 (`claim_store_v1`) created
`controller_meta`, `tasks`, `leases`, `idempotency`, `outbox`, `audit` and
`maintenance_owner`. Migration 2 (`bounded_claim_replay_v2`) adds
`replay_tokens`, a private one-use retry-token table.

A **populated schema-1 store** is a database whose `schema_migrations` table
records version 1 but not version 2, and in which at least one row exists in
any of `tasks`, `leases`, `idempotency`, `outbox`, `audit` or
`maintenance_owner`. Such a store holds "legacy jobs": claims, leases,
replay identities (idempotency receipts, which an old schema-1 writer may have
stored with a raw inline lease token), pending or published outbox events,
audit rows and possibly a live maintenance owner.

`controller_meta` is deliberately **not** in the populated test, so a store
holding only `store_id` and `clock_highwater` is treated as empty and migrates
(see `test_empty_v1_migrates_and_old_binary_refuses_v2`, which asserts the
clock high-water mark survives).

## 3. What the code does today (verified by reading)

`migrations.py::apply_migrations`:

1. Verifies every in-code migration digest against `REVIEWED_MIGRATION_DIGESTS`
   (`MigrationRefused` "is not reviewed").
2. Runs `CREATE TABLE IF NOT EXISTS schema_migrations` (a no-op on a schema-1
   store, which already has it).
3. Refuses a database recording a newer version than the code knows, and any
   applied migration whose recorded digest differs from the pinned one.
4. For each unapplied version it opens `BEGIN IMMEDIATE`. For `version == 2`
   it runs `SELECT 1 FROM <table> LIMIT 1` over the six tables above; any hit
   raises `MigrationRefused("populated legacy store requires accepted cutover disposition")`.
   The `except BaseException` branch issues `ROLLBACK` and re-raises, so no
   migration-2 statement and no `schema_migrations` insert runs.

`store.py::ControllerStore.__init__` calls `apply_migrations` and on any
exception closes the connection and re-raises, so a refused open leaves the
store unusable by this code but its rows intact.

Caveat: "refused before mutation" refers to schema and row content. The open
path still sets `PRAGMA journal_mode=WAL` and `synchronous=FULL` on the
connection first, and `prepare_private_store` runs before that, so opening a
store with this code is **not a read-only operation at the file level**.
Detection (section 4) therefore does not use the controller code.

Tests (all in `src/tests/orchestrator_controller/test_migrations.py`):

| Test | What it establishes |
| --- | --- |
| `test_populated_v1_refuses_without_changing_rows` | A schema-1 store with one `idempotency` row raises `MigrationRefused` matching `disposition`; the row set and `schema_migrations` (still only version 1) are unchanged. |
| `test_empty_v1_migrates_and_old_binary_refuses_v2` | An empty schema-1 store migrates to version 2, keeps `clock_highwater`, and a binary with only migration 1 then refuses with `newer`. |
| `test_newer_schema_is_refused` | Rolling code back below a recorded migration refuses. |
| `test_tampered_recorded_digest_is_refused`, `test_unreviewed_migration_is_refused_before_it_runs`, `test_every_migration_matches_its_reviewed_digest` | Digest pinning. |
| `test_fresh_store_records_reviewed_versions_and_reopens` | A new path yields an empty version-2 store. |

Test coverage gap, stated plainly: the populated-refusal test exercises only
the `idempotency` table. The other five tables are covered by the code's loop
but not by a dedicated test. Behaviour for a populated store with no
`schema_migrations` table at all (pre-framework) is untested and not claimed.

## 4. Read-only detection

Use a read-only SQLite handle. Do not open the store with the controller code
and do not run any migration. If the controller process may be running, stop at
the operator's discretion first, or run the same script against an online
backup copy (see option 2 step 2; under REFUSE use section 5.1 (b), which
changes no schema or row content in the original). A WAL-mode database opened `mode=ro` may
still need its `-wal`/`-shm` files to be readable; if the open fails, use the
backup copy rather than loosening the mode.

"Read-only" here means the script changes no schema or row content. It does
not mean no files change: on a WAL-mode store that has no sidecars, the
`mode=ro` open creates an empty `<store-db>-wal` and a `<store-db>-shm` and
leaves them behind when it exits, because a read-only connection cannot
remove them (rehearsed, section 5.5). Every store this script inspects,
including the new store in section 5.2 step 6 and the backup in step 3, may
therefore have sidecars afterwards even after a clean shutdown. Treat them
as part of the store whenever files are moved or hashed.

**READ-ONLY** (Python 3 with `sqlite3`; `-I` isolates from the working directory):

```sh
python -I - "<store-db>" <<'PY'
import pathlib, sqlite3, sys
PINNED = {1: "00b385b918214207f31c5bc2edaecb0c6a11af2f5cb24f0dc6bfaf82fad29b60",
          2: "fa4735540e771fcc15f88559493aa6e5c999dca9d3fb651dd68e9b2306558a39"}
# Build the URI from the resolved path so "%", "#", "?" and spaces in the path
# are percent-encoded; plain string concatenation opens or creates the wrong file.
uri = pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
db = sqlite3.connect(uri, uri=True)
db.isolation_level = None  # explicit transaction control
db.execute("PRAGMA query_only=ON")
db.execute("BEGIN")  # one read transaction: every query below sees one snapshot
tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
print("tables:", sorted(tables))
if "schema_migrations" not in tables:
    sys.exit("no schema_migrations table: outside this packet, stop and escalate")
for v, name, digest in db.execute("SELECT version, name, digest FROM schema_migrations ORDER BY 1"):
    print("migration", v, name, "digest_matches_pin=", PINNED.get(v) == digest)
for t in ("tasks", "leases", "idempotency", "outbox", "audit", "maintenance_owner",
          "replay_tokens", "controller_meta"):
    if t in tables:
        print("rows", t, db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0])
if "tasks" in tables:
    print("tasks by state:", db.execute("SELECT state, COUNT(*) FROM tasks GROUP BY 1").fetchall())
if "leases" in tables:
    print("leases by state:", db.execute("SELECT state, COUNT(*) FROM leases GROUP BY 1").fetchall())
    print("active lease max expires_at (us):", db.execute("SELECT MAX(expires_at) FROM leases WHERE state='active'").fetchone()[0])
if "outbox" in tables:
    print("unpublished outbox:", db.execute("SELECT COUNT(*) FROM outbox WHERE published_at IS NULL").fetchone()[0])
if "maintenance_owner" in tables:
    print("maintenance owner scopes/expiry:", db.execute("SELECT scope, epoch, expires_at FROM maintenance_owner").fetchall())
db.execute("COMMIT")
PY
```

**Windows (PowerShell)** rejects the `<<'PY'` heredoc. For this and every
`python -I - ... <<'PY'` block in this packet: save the lines between the
`<<'PY'` line and the closing `PY`, unchanged, as a `.py` file in the private
evidence directory, then run it from PowerShell with the arguments that
followed the `-`. For the script above:

```powershell
python -I "<file>.py" "<store-db>"
```

The same script works for every disposition.

The script runs every query inside one `BEGIN` read transaction. In WAL mode
that gives a single consistent snapshot, so the counts, states and lease
expiry in one report cannot disagree because a writer committed between
queries. The snapshot is only as current as its start; the stopped-writer
requirement below is still what makes the report final. The same script also
works on an online backup copy.

Do not print `lease_token`, receipt bodies, `token_digest` or `controller_meta`
values; counts and states are enough for classification.

Classification:

| Observation | Class | Code behaviour |
| --- | --- | --- |
| `schema_migrations` has 1 and 2 | Already migrated (not legacy) | Opens normally. |
| Only version 1, all six tables have 0 rows | Empty schema-1 | Migrates to 2 on open. |
| Only version 1, any of the six tables has rows | **Populated schema-1** | `MigrationRefused`, rows untouched. |
| Version above 2, or any digest mismatch | Not schema-1 | Refused (newer or digest). Outside this packet. |
| No `schema_migrations` table | Unknown | Untested. Escalate. |

Also record whether a schema-1 writer process is still alive: the claim
contract (section 10) states that an already-open schema-1 writer is **not
fenced** by migration 2 and can keep mutating the store under its old rules.

## 5. Operator choices

Support summary (read this first):

| Choice | Supported by code today? |
| --- | --- |
| Refuse | **Yes.** It is the current behaviour. |
| Quarantine | **Partly.** The code needs nothing new: opening a fresh path creates an empty version-2 store. The file moves and evidence handling are manual operator steps. The consequence (legacy replay identities are abandoned) is an operator decision, not a code feature. |
| Drain | **No tooling.** There is no drain command, no reconciliation tool for `reconcile` tasks (contract section 12), and drain alone **does not make migration pass**: completed tasks and idempotency rows still make the store populated. Drain is only a precondition to quarantine or to a future migrate path. |
| Migrate | **No. It does not exist.** The code refuses; no cutover, compatibility mapping, counter reset or row transformation is implemented. It would need new reviewed code (section 5.4). Do not describe it as available. |

Common precautions for any choice that touches the store (all **OPERATOR-RUN**):
serving stays off; controller expiry worker stopped; no schema-1 writer running
(check by the operator's own process inventory, not assumed); one operator
session per store; do not delete a database that holds `active` leases or
`reconcile` tasks (contract section 10).

### 5.0 Safeguards for file operations

Before any backup or restore writes data, verify the destination directory
is private. For restore, check the actual `<store-dir>` separately from the
backup directory. On POSIX verify operator ownership, mode 0700 and trusted
ancestors, then use `umask 077`. On Windows verify operator ownership,
trusted ancestors and an inheritable operator-only DACL on the actual NTFS
destination. Before the restore, create an empty probe in that directory
with the same operator token and Python executable, using exclusive binary
creation (`open(path, "xb")`). Verify the probe's owner and effective file
DACL before removing it. Keep the verified directory and its permissions
stable through the copy. Stop before writing store contents if the probe or
directory check fails. Verify the restored file's owner and DACL again
before opening it.

For every move (quarantine, rejected, damaged and return to live names),
require all three destination names (main, WAL and SHM) to be absent,
including dangling links and reparse points, even if a source sidecar is
missing. Stop on collisions and choose fresh move-aside names. Move on the
same filesystem with no overwrite (`mv -n` on POSIX or
`[System.IO.File]::Move(source, destination)` without overwrite on Windows;
the refusal audit spool is a directory and is moved as described below).
After each move confirm the source disappeared and the destination hash
matches the source hash recorded before the move. A skipped move can exit
successfully. On a partial move stop, record all file locations and do not
open the store. Keep all moved-aside files.

**Refusal audit spool (IC-25).** Stores run by controller code with the
durable refusal audit keep refusals that could not get the write lock in a
fourth name beside the database: the directory
`<store-db>.refusal-audit-spool`, one `event-*.json` file per refusal, each
naming its own store id and event id. Its `rejected` subfolder holds files the
controller set aside (bad content, or another store's), each under its earlier
name plus a random suffix. Legacy schema-1 stores from before that change have
no spool. Treat it as part of the store in every step:

- Section 4 report: after quiescing, record whether the spool exists, and the
  number and per-file SHA-256 of every file under it, including `rejected` and
  any leftover temporary file. Take this record again immediately before a move.
- Backup: the SQLite online backup does not contain spooled records, and a
  restore from the backup alone cannot recover them. Empty the spool before the
  backup (below). One write transaction handles only a few files, so opening
  the store is not enough.
- Moves: require the destination spool name to be absent too, and move the
  spool together with main, WAL and SHM to the matching
  `quarantine-`, `rejected-` or `damaged-<run-id>.db.refusal-audit-spool`
  name, or back to the live name. It is a directory: use `mv -n` on POSIX or
  `[System.IO.Directory]::Move(source, destination)` on Windows
  (`[System.IO.File]::Move` cannot move it). Afterwards confirm the source
  disappeared and the destination's file count and per-file SHA-256 match the
  section 4 record.
- New or restored store: confirm the live spool name is absent before the
  first open. A fresh store never imports records that name another store; its
  next write moves them into that spool's `rejected` subfolder. They then sit
  beside the wrong store: move them back to the store they name, under their
  `event-*.json` names (without the random suffix).

**Emptying the spool before a backup** (**OPERATOR-RUN**). Writers stay
stopped. Do this only when the spool exists and the section 4 report shows
versions 1 and 2: opening a store with the controller code writes to it, and
would migrate an empty schema-1 store. Use an interpreter that has the reviewed
code revision installed:

```sh
python -I - "<store-db>" <<'PY'
import os
import sys
from datetime import UTC, datetime
from orama.graph.private_store import validate_private_directory
from orama.orchestrator_controller.store import ControllerStore
if not os.path.isfile(sys.argv[1]):
    sys.exit("no store at this path; nothing was opened or created")
spool = sys.argv[1] + ".refusal-audit-spool"
for folder in (spool, os.path.join(spool, "rejected")):
    if os.path.lexists(folder):
        validate_private_directory(folder)  # before opening, which already imports
store = ControllerStore(sys.argv[1], clock=lambda: datetime.now(UTC))
try:
    print("store_id=" + store.store_id)
    print(store.drain_refusal_spool())
finally:
    store.close()
PY
```

It first prints the store id, a random name that is not secret. The spool is
empty only when it then prints `remaining=0`, `rejected=0` and
`other=0`. `other` counts every entry that is neither an event record nor the
`rejected` folder, such as a temporary file left by a crash. Then run the
section 4 report again (the drain adds audit rows), use that as the pre-change
report, and take the backup.

**Restoring room in a full spool** (**OPERATOR-RUN**). The spool holds about
10,000 entries, and files in `rejected` count. At the limit every refusal that
needs the spool returns `controller.busy`. The command above makes room by
importing good records, but it never empties `rejected`. If files accumulate
there, only archiving or removing them restores room:

1. Stop writers, run the command above and note `rejected` and `other`.
2. Review the files in `rejected`. Compare the `store_id` in each with the id that
   the command printed. Move one that names another store back to that store. One that names this store can be tried again, as described under
   "Reconciling those records after a restore".
3. Copy the rest to a new private `<evidence-dir>/<run-id>/rejected-archive`,
   outside the spool, and compare per-file SHA-256. Do not archive inside the
   spool: files left there still count.
4. Only then remove the files you archived from `rejected`. Keep the folder.
5. Run the command again and add up `remaining + rejected + other`. The total
   must be below 10,000 before writers restart; a lower `rejected` alone does not
   show that there is room. If temporary files (`other`) hold the space, handle
   them first as described under "Reconciling a temporary file".
6. Find out why the files were bad before restarting writers.

**Reviewing refusals from unverified callers** (**OPERATOR-RUN**). Callers
without a verified transport share one audit record. Later ones are not written
until an operator reviews it, so a waiting record is a signal to look, not a count:

1. Save the script below as `review.py` outside the repository. Run it with the
   reviewed code revision and only the store path. It prints the waiting record:
   event id, principal, operation, refusal, time and digest. The principal is unproven.
   All `None` means that no record is waiting. The record is read from `audit`,
   where it cannot change. If the script raises `controller.busy`, a writer holds
   the lock, the disk is full or the record cannot be read just now. If it raises
   `PermissionError`, the spool or its `rejected` folder is not private or has
   another owner. Resolve that first.
2. Check the transport's own logs for who connected, how often and since when.
   Block or fix the source first.
3. Then run it again with that exact event id and digest and your own opaque operator
   id. It prints `True` when the review was recorded and one new record is allowed, and
   `False`, with no review recorded, when that record is not the one waiting now. After
   `False`, start again at step 1. Never reuse an event id or digest from before a restore.

```sh
python -I review.py "<store-db>"
python -I review.py "<store-db>" "<event-id>" "<digest>" "<operator-id>"
```

```python
import os
import sys
from datetime import UTC, datetime
from orama.graph.private_store import validate_private_directory
from orama.orchestrator_controller.store import ControllerStore
if not os.path.isfile(sys.argv[1]):
    sys.exit("no store at this path; nothing was opened or created")
spool = sys.argv[1] + ".refusal-audit-spool"
for folder in (spool, os.path.join(spool, "rejected")):
    if os.path.lexists(folder):
        validate_private_directory(folder)  # before opening, which already imports
store = ControllerStore(sys.argv[1], clock=lambda: datetime.now(UTC))
try:
    if len(sys.argv) == 2:
        print(store.unverified_refusals())
    else:
        print(store.review_unverified_refusals(sys.argv[4], sys.argv[2], sys.argv[3]))
finally:
    store.close()
```

`suppressed` is always 0 here, because each process counts its own repeats. A new
record soon after a review can mean that the source is still active. It can also
be an older request: two processes that both saw no waiting record can each save
one before the review, and the second can be audited, under the next number, only
after it. Check the transport's own logs; the record alone does not prove a new
request. Do not keep reviewing records away while the source is active. Do not run
this on a populated schema-1 store.

**When the spool cannot be emptied** (this code refuses to open the store,
records are unreadable or rejected, or other entries remain), the sealed backup is **not complete
evidence on its own**. Before sealing, copy the whole spool directory to a new
private `<evidence-dir>/<run-id>/spool-copy` beside the backup, not into it.
Record the per-file SHA-256 of the copy and compare it with the original,
record any file that could not be copied and why the spool could not be
emptied, and state with the backup hash that the sealed backup does not contain
those records.

**Reconciling those records after a restore** (**OPERATOR-RUN**). A restored
backup keeps the store id, so the copied records still belong to it. Each saved
record is imported once: a copy of one that the backup's `audit` table already
holds is dropped. A shared record of unverified callers also holds a random
`save_id`, so two saves are two records even when all their other fields are equal.
First complete the restore checks below. Then, with writers
stopped and the live spool name absent, copy (do not move) `spool-copy` to
`<store-db>.refusal-audit-spool`, keep it private (directory 0700 and files
0600 on POSIX, the operator-only DACL on Windows, both owned by the account
that runs the controller), verify the hashes and run the command above. It
checks the folder and its `rejected` subfolder before it opens the store. If
either is not private or has another owner, it raises `PermissionError` and
imports nothing; correct the folder and run it again. The import is done when
it prints `remaining=0`. The `audit` count must then exceed the pre-change report
by the number of copied `event-*.json` files that are neither now in `rejected`
nor a copy of a record the backup already held. Count only files at the top of
`spool-copy`, not under its `rejected`, and count copies of one save once. A file
that this run set aside is in the live `rejected` under its name plus a suffix and
was not there in `spool-copy`. The command adds no other audit rows.

`remaining=0` does not cover the copied temporary files: they are counted in
`other` and may hold complete records. After the `audit` check, handle every
`.event-*.tmp` file as described under "Reconciling a temporary file". Do not
accept the restore or restart writers until the command also prints `other=0`.

To see whether the backup already held a file's record, read `audit` in a
disposable private copy of the backup. It is a copy only if one row has the file's
`actor`, `action`, `outcome`, `policy_version` and `occurred_at`, and also:

- the file's `event_id`, with an empty `lineage` if the file has no `save_id`,
  or else `{"save_id":"<save_id>"}`; or
- the event id of a shared record with a later number, with `lineage`
  `{"save_id":"<save_id>","spooled_as":"<event_id>"}`, or only the `spooled_as`
  part if the file has no `save_id`.

A shared record with the same event id that fails this is a different record. It
is imported under the next unused number and adds a row.

Files under `rejected` are not read. To retry one that names this
store, move it up into the spool under its `event-*.json` name and run the
command again; if it is set aside again, keep it as evidence only. A spool
moved aside with a damaged or replaced store may also hold refusals made after
the backup; they can be added from a copy the same way. Record that choice.
Import before starting any writer (one that runs during the import can add a
second waiting record), then run the review command above until it
shows no waiting record. The shared record of unverified callers can come from a
time after reviews that the backup does not hold. It waits for a review as soon as
it is imported, however many reviews are missing, and one that was already reviewed
can be shown again. So here too a new record straight after a review does not prove
that the source is still active; check the transport's own logs. If a writer ran
first, its own record may already use the same event id. The copied one is then
audited under the next unused number and waits for its own review.
Never place a spool beside a store its records do not name.

**Before older code opens the store** (**OPERATOR-RUN**). Controller code from
before `save_id` moves every record that has one to `rejected`, even a valid
one, and does not show it as waiting. With writers stopped, first list
`<store-dir>` (`ls -la "<store-dir>"` on POSIX, `Get-ChildItem -Force` on Windows)
without opening the store:

- If the listing succeeds and has no `<store-db>.refusal-audit-spool`, there is
  nothing to empty and this check is met. This is the usual case for a populated
  schema-1 store, which the current code refuses to open, so the command above
  cannot report on it. A link with that name, even a broken one, counts as present.
- If the name is present and the section 4 report shows versions 1 and 2, run the
  command above with the current code until it prints `remaining=0`, `rejected=0`
  and `other=0`.
- In every other case (the listing fails, the spool lies beside a schema-1 store,
  or the command does not reach those zeros), do not start the older controller on
  this store. If there is a spool, make a hash-verified `spool-copy`.

This also applies to the schema-1-compatible binary of Option DRAIN (section 5.3).

**Reconciling a temporary file** (**OPERATOR-RUN**). A crash just before the
final rename leaves `.event-<random>.tmp`, which may hold a complete record. The
drain does not read it. The random part is not the event id; that is inside the
file. This applies before a backup and to a spool put back after a restore:

1. Stop writers, make a hash-verified `spool-copy` of the file (never rename
   inside `spool-copy`) and run the drain command above, so that no saved record
   already uses the name.
2. Save these lines as `eventid.py` outside the repository and the store folder:

   ```python
   import json
   import re
   import sys
   with open(sys.argv[1], "rb") as file:
       print(re.fullmatch("event-[0-9a-f]{32}", json.load(file)["event_id"]).group())
   ```

   Then print the event id saved in the file, in any shell:

   ```sh
   python -I eventid.py "<temporary-file>"
   ```

3. If it prints an event id, rename the file in the live spool to
   `<event-id>.json`, without overwriting, and run the drain command again. The
   record is imported once; one that `audit` already holds is dropped. If the
   drain moves it to `rejected`, it was not imported; keep it as evidence.
4. If it raises `json.decoder.JSONDecodeError`, `UnicodeDecodeError`,
   `KeyError`, `TypeError`, `AttributeError` or `RecursionError`, the file was read but has no
   usable event id. It is incomplete or foreign and cannot be imported. Archive
   it and then remove it, as for `rejected` files under "Restoring room in a full
   spool".
5. Any other failure says nothing about the file. Touch no file: fix the cause
   and run step 2 again. Examples are `python` not found, a `SyntaxError`
   (`eventid.py` was not saved as shown), `FileNotFoundError` (wrong path) and
   `PermissionError` (no access).

For a backup restore, verify that the sealed backup is standalone (no WAL
or SHM) and matches its recorded SHA-256. Quiesce all processes, preserve
the current files as above and confirm that all three live names and the live spool
name are absent.
Use an exclusive byte copy in the private store directory, with the backup
and destination as arguments to this Python script:

```python
import os
import shutil
import sys

with open(sys.argv[1], "rb") as source, open(sys.argv[2], "xb") as target:
    shutil.copyfileobj(source, target)
    target.flush()
    os.fsync(target.fileno())
```

Verify permissions (0600 on POSIX) and the restored hash against the sealed
backup hash before any SQLite open. Compare the subsequent section 4 report
with the pre-change report. Stop on any failed check and preserve any
partial copy using fresh no-clobber names before retrying.

### 5.1 Option REFUSE (supported today)

- Meaning: leave the schema and rows of the populated store as they are and keep
  running the refusal. The controller composed against it cannot open it. This does
  not keep the files byte for byte: a read-only SQLite open can create or update
  the sidecars (section 4).
- Preconditions: section 4 classification; for evidence form (b) below, a
  private destination (section 5.0).
- Steps: record the section 4 output, the code revision and the content hashes
  below in `<evidence-dir>`. Do not change the store's schema or rows.
- Evidence to keep: section 4 output with UTC time, code SHA
  (`git rev-parse HEAD` of the deployed `oramasys` revision), and SHA-256
  values (`sha256sum`, or `Get-FileHash -Algorithm SHA256` on Windows) taken
  one of two ways. A hash of `<store-db>` alone is not enough: committed rows
  can be only in its WAL.
  - (a) Every connection closed. A connection that only reads can still
    checkpoint the WAL into the main file when it closes, so stop every process
    that has `<store-db>` open, readers as well as writers, and confirm it with
    the host's own handle tooling. Run section 4, let it exit, then keep the
    store closed to everything until the last hash is recorded. If you cannot
    guarantee that, use (b). Hash each of `<store-db>`, `<store-db>-wal` and
    `<store-db>-shm` that is present and record any absent one as `absent`. Hash after the report,
    because the `mode=ro` open can create sidecars (section 4). Main plus WAL
    identify the content; `-shm` is an index that any open can change.
  - (b) A connection cannot be closed or kept closed. Take one online backup
    through a read-only source. Do not use the section 5.2 step 2 `sqlite3 ".backup"`
    here: it opens the original read-write and can fold its WAL into the main
    file (section 5.5). The backup holds receipt bodies and lease tokens, so
    first prepare and verify a private destination as in section 5.0 and
    section 5.2 step 2. Save this as a `.py` file there and run it as
    `python -I "<file>.py" "<store-db>" "<evidence-dir>/<run-id>/controller-refuse.db"`:

    ```python
    import pathlib, sqlite3, sys, time

    DEADLINE_SECONDS = 30
    SQLITE_DONE = 101  # a named constant only from Python 3.11

    def give_up_when_late(status, remaining, total):
        if status != SQLITE_DONE and time.monotonic() > deadline:
            raise TimeoutError

    uri = pathlib.Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
    source = sqlite3.connect(uri, uri=True, timeout=1)
    open(sys.argv[2], "xb").close()  # fails rather than overwrite
    target = sqlite3.connect(sys.argv[2], timeout=1)
    deadline = time.monotonic() + DEADLINE_SECONDS
    try:
        source.backup(target, progress=give_up_when_late)
    except TimeoutError:
        sys.exit("backup not finished: the store stayed locked; keep the partial file and escalate")
    finally:
        target.close()
        source.close()
    print("backup finished")
    ```

    The deadline limits the wait for a lock, not the copy itself: the copy is
    one step, so a writer that keeps committing cannot restart it. The script
    succeeded only if it exits 0 and prints `backup finished`. If it reports that
    the store stayed locked, keep the partial file in the private directory,
    never use it as evidence or for a restore, record the message and escalate.
    After any other failure, keep and do not use whatever file it left, and
    choose a new name before trying again. If the
    read-only open itself fails, as it can when the sidecars are not readable,
    this backup cannot work either: stop, record the error and escalate. Do not
    loosen the mode or the permissions. After a successful run, confirm the
    backup has no WAL or SHM and hash it before anything opens it, then run
    section 4 on a disposable private copy (as in section 5.2 step 3). That
    hash and report are the evidence. They describe the store as of the
    backup, not after later writes.
- Risks: the controller cannot serve claims on this store. Legacy rows stay
  unresolved. No risk of data loss.
- Rollback: none needed. No schema or row content is changed, though the
  files can change (sidecars, or a stopping writer's checkpoint).

### 5.2 Option QUARANTINE (manual, uses today's code)

- Meaning: preserve the legacy store untouched in a quarantine location and
  start the controller on a new empty store. Legacy claims are **not**
  migrated or honoured; replay identities for legacy idempotency keys are
  abandoned (ledger: cross-version replay identity "remains held until an
  accepted disposition").
- Preconditions: section 4 run; operator has decided legacy jobs may be
  abandoned or re-submitted; no schema-1 writer alive; no controller process
  holds `<store-db>`; wait out the longest active lease expiry from section 4
  if any lease is `active` and the operator wants them to lapse naturally
  (otherwise accept that active leases are abandoned).
  Use the final stopped-writer report to record the unpublished outbox count
  and an affected-event manifest in private evidence. The fresh publisher
  only reads its new store. Returning the legacy file restores the current
  controller's refusal and does not resume delivery. If the count is
  nonzero, REFUSE by default. Before quarantine, require either completed
  delivery through a reviewed schema-1-compatible route with reconciled
  acknowledgments, or explicit operator acceptance of nondelivery for the
  affected events with downstream impact and follow-up recorded. This packet
  supplies no legacy delivery tooling. Never mark rows published to clear
  the gate.
  Also name the controller composition that step 5 will start. This repository
  ships the `ControllerStore` library but no controller CLI, and only tests
  construct it, so the composition is external. Record its name, entry point
  and revision, and before step 1 confirm that it is available and starts on
  this host, tried against a throwaway store path in a private directory,
  never `<store-db>`. If none is available, do not start: choose REFUSE.
- Steps (**OPERATOR-RUN**):
  1. Stop every process that has `<store-db>` open. Confirm with the host's
     own process/handle tooling. If the refusal audit spool exists, empty it
     now, or preserve a copy beside the backup (section 5.0), before step 2.
  2. Prepare an owner-only destination **before** writing the backup,
     because the backup contains receipt bodies and lease tokens: on POSIX,
     `umask 077`, create `<evidence-dir>/<run-id>` with mode 0700, and
     confirm the backup file ends up 0600; on Windows, create the directory
     and use `icacls` to remove inherited access and grant only the operator
     account before the backup is written. Verify privacy under section 5.0
     and use a fresh evidence directory with the backup and both sidecar
     names absent. Then take an SQLite online backup (not a file copy while WAL is active; claim
     contract section 11) in one of two ways:
     - With the `sqlite3` command-line tool. It is a separate install that
       Python does not include; check with `sqlite3 --version` first. The timeout
       limits the wait for a lock to 5 seconds:
       `sqlite3 "<store-db>" ".timeout 5000" ".backup '<evidence-dir>/<run-id>/controller-pre-quarantine.db'"`
     - Without that tool, on Windows or POSIX: save the section 5.1 (b) script
       in the private directory and run
       `python -I "<file>.py" "<store-db>" "<evidence-dir>/<run-id>/controller-pre-quarantine.db"`.
       It opens the original read-only, so an un-checkpointed WAL stays beside
       the original; step 4 then hashes and moves it with the main file.

     If either form fails or times out, stop before step 3. Keep the partial
     file private and unused, and escalate.
  3. Verify the closed backup is standalone with no WAL or SHM and record
     its SHA-256 before opening it. Compare the section 4 report on a private
     disposable copy with the pre-change report. Keep the original backup
     sealed and its hash separate from step 4's rollback reference hashes.
  4. With nothing holding the files open, record the rollback reference
     hashes immediately before the move: `sha256sum` of `<store-db>` and of
     `<store-db>-wal` and `<store-db>-shm` if present, one hash per file that
     will be moved. Take them here, not before the backup: if the original
     had an un-checkpointed WAL, the step 2 command-line backup folds it into the
     main file and removes the sidecars, so an earlier hash would not match a correct
     rollback (rehearsed, section 5.5).
     Apply section 5.0, then move the original aside **with its sidecar files**
     on the same filesystem:
     use `<store-dir>/quarantine-<run-id>.db` and corresponding names for
     any WAL and SHM files, and for the spool folder. Keep owner-only
     permissions (directory 0700, file 0600 on POSIX).
  5. Start the composition named in the preconditions against `<store-db>`
     (now absent). The store creates itself empty at version 2. If no
     composition can run now, do not go on to step 6; use Rollback below. With
     no new store there is nothing to move to `rejected-*` (if a failed start
     left anything at the live names, the spool included, move it there as Rollback
     says), but the check that all live names are absent and the hash
     comparison still apply.
  6. Verify read-only: section 4 script on the new file shows versions 1 and 2
     with matching pins and zero rows in the six legacy tables.
- Evidence to keep: backup path and hash, quarantine path, before/after
  section 4 outputs, list of abandoned idempotency keys and tasks (counts at
  minimum; key names only if the operator decides they are not sensitive),
  outbox disposition and supporting evidence, UTC times.
- Risks: callers retrying a legacy idempotency key get a fresh claim path
  instead of the original receipt; legacy `reconcile` tasks and `active`
  leases are no longer visible to the controller; clock high-water mark
  restarts on the new store (a backward clock step relative to the old store
  is not guarded across the move); an audit trail split across two files.
- Rollback (**OPERATOR-RUN**): require every process holding the database
  (controller, expiry worker, any tool) to stop and confirm with the host's
  process/handle tooling. Apply section 5.0, then move the new store's main file **and** any
  `<store-db>-wal` and `<store-db>-shm` sidecars together to matching
  `<store-dir>/rejected-<run-id>.db`, `rejected-<run-id>.db-wal` and
  `rejected-<run-id>.db-shm` names (do not delete them). Move the new store's
  `<store-db>.refusal-audit-spool`, if present, to
  `rejected-<run-id>.db.refusal-audit-spool` as section 5.0 says. Remember that the
  step 6 check may have left sidecars on the new store even after a clean
  shutdown (section 4). List `<store-dir>` (`ls -la "<store-dir>"` on POSIX,
  `Get-ChildItem -Force` on Windows) and confirm that no `<store-db>`,
  `<store-db>-wal`, `<store-db>-shm` or live spool folder exists. Do not go on until the listing
  shows none: a stray new-store WAL left beside the restored original is
  replayed into it on the first open, gives a mix of new-store and legacy
  pages that `PRAGMA integrity_check` still reports as ok, and is written into
  the main file permanently (rehearsed, section 5.5). Then move
  `quarantine-<run-id>.db`, its sidecars and its spool folder back to the
  `<store-db>` names.
  **Before opening the restored store with anything**, compare `sha256sum`
  of each restored file with the step 4 rollback reference hash for that file
  (never with the backup hash). Only then run the section 4 script and
  compare with the pre-quarantine output. If any hash or the report differs,
  the restored file is no longer the original; the only clean source left is
  the online backup. The restored store is populated schema-1 again and is
  refused by current code, which is the original state.
  If the original file is damaged, or a hash or the section 4 report differed
  above, the file now at `<store-db>` is not usable. Restore from the online
  backup in this order (**OPERATOR-RUN**; every process holding the database
  is still stopped). Apply section 5.0. First move the damaged `<store-db>` **and** any
  `<store-db>-wal` and `<store-db>-shm` together, on the same filesystem, to
  matching `<store-dir>/damaged-<run-id>.db`, `damaged-<run-id>.db-wal` and
  `damaged-<run-id>.db-shm` names (keep them, do not delete them), and the spool
  folder to `damaged-<run-id>.db.refusal-audit-spool`. Then list
  `<store-dir>` as above and confirm that none of the four live names
  exists; do not restore while any is left, because a stray sidecar is
  replayed into the restored file on the first open (rehearsed, section 5.5).
  Complete the exclusive restore under section 5.0 and compare the section 4
  report with the pre-quarantine report.

### 5.3 Option DRAIN (manual; no tooling; not sufficient alone)

- Meaning: bring the legacy store to a state with no live work before any
  other action: no `active` leases, no `reconcile` tasks, no unpublished
  outbox events, no running schema-1 writer.
- Preconditions: operator controls and can stop every schema-1 writer; a
  schema-1-capable binary or reviewed manual procedure exists for resolving
  `reconcile` tasks. **This packet found neither in `oramasys`**: the controller
  module has no reconciliation tooling (contract section 12) and the pinned
  code cannot open a populated schema-1 store at all.
- Steps (**OPERATOR-RUN**, outline only): stop writers; take the
  section 5.2 step 2 owner-only backup and complete step 3 verification and
  hash recording before any recovery, reconciliation or delivery; resolve
  expired leases (below);
  decide each `reconcile` task by
  an operator reconciliation decision recorded in `<evidence-dir>`; confirm
  by repeated section 4 runs that counts are stable and active leases,
  reconcile tasks and unpublished events are all zero. Use the reviewed
  delivery path required by section 5.2. Waiting alone does
  not change stored state: a lease left `active` past its `expires_at` stays
  `active` in the file until the controller's recovery path rewrites it.
  That path is `ControllerStore.recover_expired(owner_id, epoch, limit=...,
  owner_ttl=...)` in `store.py` (driven by `ExpiryWorker.sweep_once` in
  `expiry.py`). It needs the live `expiry` maintenance ownership, then marks
  each expired lease `expired` and moves the task to `pending` (`pure`) or
  `reconcile` (`external`). The drain condition (no `active` leases) is
  claimed only after that procedure has run to completion and section 4 shows
  zero `active` leases. Because current code refuses to open a populated
  schema-1 store, the procedure must be run by a schema-1-compatible binary
  reviewed for this purpose, after the check "Before older code opens the store"
  in section 5.0; none is shipped here, so without one drain stops
  at this step and the operator falls back to REFUSE or QUARANTINE. This also
  means the "expiry worker stopped" precaution above applies to every other
  process, not to the single reviewed recovery run. Do not edit rows
  with SQL. A direct UPDATE or DELETE bypasses the reviewed state machine and
  is not endorsed by this packet.
- Evidence: stable section 4 outputs before and after, the reconciliation
  decisions, UTC times.
- Risks: a drained store is still populated (completed tasks, idempotency rows,
  audit rows remain) and is still refused by current code. Drain therefore ends
  in REFUSE, QUARANTINE, or a future MIGRATE.
- Rollback: drain by waiting changes nothing in the file. But the recovery
  run (`recover_expired`) rewrites lease and task rows (and extends the
  `expiry` maintenance ownership row). Reconciliation and delivery can also
  change the store, including outbox acknowledgment state. Restore from the
  sealed, verified pre-DRAIN backup whenever recovery, reconciliation, or
  delivery changed persistent state and DRAIN must be rolled back.
  Restore (**OPERATOR-RUN**; the controller is stopped and nothing has
  `<store-db>` open). Apply section 5.0. First move the changed `<store-db>` **and** any
  `<store-db>-wal` and `<store-db>-shm` together to matching
  `<store-dir>/damaged-<run-id>.db`, `damaged-<run-id>.db-wal` and
  `damaged-<run-id>.db-shm` names (keep them, do not delete them), and the spool
  folder to `damaged-<run-id>.db.refusal-audit-spool`. Then list
  `<store-dir>` and confirm that none of the four live names exists
  (as in section 5.2). Restore under section 5.0 using the sealed pre-DRAIN
  backup and compare with the pre-DRAIN report. Before choosing the next
  disposition or resuming a writer, reconcile the effects of reconciliation
  and delivery with their external records and acknowledgments. Keep that
  record even when the local database needed no restore.

### 5.4 Option MIGRATE (not implemented; needs new code)

- Meaning: convert a populated schema-1 store in place or into a new store,
  preserving claims and replay identities.
- Status: **not available.** No code path does this. The ledger states that no
  drain, compatibility mapping, counter reset or destructive cleanup is
  selected.
- What would have to exist before this option is offered (each a reviewed
  change, none done here): a decision on cross-version replay identity
  (IC-20) and retry-token allowance for legacy receipts; a writer-quiescence
  or fencing policy for open schema-1 writers; a migration 3 or an offline
  cutover tool with its digest added to `REVIEWED_MIGRATION_DIGESTS`; a change
  to the version-2 populated-store gate (or an explicit accepted-disposition
  input that the gate checks); tests for each table, for interrupted runs and
  for a refused older binary; reconciliation tooling for `reconcile` tasks;
  rehearsal on a copy; then renewed review of the new head per the operator
  review procedure (no code change after acceptance without renewed review).
- Rollback: MIGRATE is not available in this packet (no migration is
  implemented or accepted), so its rollback and fallback is the QUARANTINE
  rollback in section 5.2: the original populated schema-1 store is left
  untouched until a future migration design is accepted. Any future migration
  design must ship its own tested rollback before it can be chosen.

### 5.5 Rehearsal record: QUARANTINE and its rollback on throwaway stores (2026-12-19)

This answers the review item "verify rollback, including sidecars". It is a
rehearsal on synthetic stores only. No real store was opened, copied or
read, and nothing here is real-host or Windows evidence. Results are given as
SHA-256 values and pass/fail lines only; no store contents are recorded.

| Item | Value |
| --- | --- |
| Packet revision rehearsed | this branch at `b1aa35859d7910c69f97972e5912e1fc7d2d349d` |
| Controller code used | `src/` at the same commit (identical to `origin/main` `d620d1b0f32275cafbf949c9d96a5650aef37240`; this branch changes only this file) |
| Environment | Linux container, Python 3.13.18, SQLite library and `sqlite3` CLI 3.45.1, POSIX permissions |
| Section 4 script, extracted verbatim from this file | sha256 `bb6b00bf70d14152b7139f137bb6d56dc2c5113c1e31891906194dd3f2df99d5` |
| Rehearsal harness, first run (not committed; steps as at `b1aa358`) | sha256 `eaa8650041a708110f18c8c510615070dad97ce871c16511bcb86065218fcd8e` |
| Rehearsal harness, second run (not committed; corrected steps below) | sha256 `45d8cc9b341b8150f1433e3c73d4f332947f6432e4837aafee2b8b7320e4ade0` |

Each scenario built a fresh populated schema-1 store in a new 0700 temporary
directory: migration 1 applied with its pinned digest, WAL mode, and
synthetic rows in all six legacy tables (4 tasks including one `reconcile`,
one `active` lease, one idempotency row, one unpublished outbox event, one
audit row, one maintenance owner). The first run used the steps as they stood at `b1aa358`. It ran section 4, steps 2 to 6 of
section 5.2 with the commands as written (`sha256sum`, `sqlite3 ... ".backup ..."`,
`mv` of main file and sidecars), started the controller code on the vacated
path, used the new store (3 tasks declared) and killed that process before a
checkpoint, so the new store had a live WAL. Then it ran the rollback. The
throwaway directory was deleted after each scenario.

First run (steps as at `b1aa358`):

| Scenario | What differed | Result |
| --- | --- | --- |
| A | Original closed cleanly; rollback as written (new store's main, `-wal`, `-shm` moved to `rejected-*` first) | **Pass.** Restored main file sha256 `56e0da2e8d445f6fa40fba152d829358bde99e4cd7f7ac5e8cb09bf62b1c463f` equals the step 2 hash, before and after opening. Section 4 report hash equals the pre-quarantine report (`8e4c913600683bd31a77e75036fdeb2a186a9906d6e911e352aede6914e178cd`). `PRAGMA integrity_check` ok. Current code refuses the restored store with "populated legacy store requires accepted cutover disposition". |
| B | Original left with an un-checkpointed WAL from a killed writer; rollback as written | **Content passes, hash check fails.** Section 4 report after rollback equals the pre-quarantine report (`ece4145172c348acf3f0ec533d71c8190ce9c6cd03738619c251b50a72a7d9e6`), integrity ok, refused by current code. But the main file hash taken in step 2 (`e3ba06536f7dbba337dee3c1c5f01b43660ce276abb54c5cee2d5defc5b970aa`) does not match after rollback (`dff4c4cb506a1c8fd9096834d00d116373e49e08eac97fb67950179979878311`): the step 2 backup opens the original read-write, folds the WAL into the main file and removes the sidecars. |
| C | Rollback done wrongly: new store's `-wal` and `-shm` left at the `<store-db>` names | **Fails, silently.** The restored original's main file still hashes to the step 2 value before any open, but the first open replays the new store's WAL pages into it. The result is a mix: the `tasks` table shows the new store's 3 rows in place of the 4 legacy rows, while the other legacy tables are unchanged. `PRAGMA integrity_check` still returns ok. The open writes the mix into the main file permanently (sha256 then `09f012ba95c15c99eacce5ab524220aa7b3f0fb74a66bab314677d667c4a0f65`). Section 4 report sha256 `f8efcc81a4dde6c3d6b10fb0accc2859ad0c210e340d0680c8d3466c192bd80d`, which differs from the pre-quarantine report. Only that report comparison and a hash taken after the open show the damage. |
| D | As C, with only the new store's `-wal` left (no `-shm`) | **Fails the same way** (same mixed section 4 report as C, report sha256 `f8efcc81a4dde6c3d6b10fb0accc2859ad0c210e340d0680c8d3466c192bd80d`; main file sha256 after open `52c182b374f8337f120b613f9aa322c5ca2ebc352885bb80cdd6a660bc4f6548`). |

Online backup restore (the damaged-original path in 5.2 and the DRAIN
restore): `sqlite3 <backup> ".backup '<new path>'"` produced a file whose
sha256 equals the backup's own hash (A: `f2b6909513de1fa806c10a06bd2292e782f418db9302f4584a2dd3196d0ccd59`, B:
`0da6a550875e43c7179e93ffa514b0b6dde6e2324bb294ae481820ec531a09d1`) and whose section 4 report equals the pre-quarantine
report.

Steps that did not behave as written. Each correction below is now applied
to sections 4, 5.2 and 5.3 of this packet:

1. **Section 4 is read-only for content, not for files.** On a WAL-mode store
   with no sidecars, the `mode=ro` open creates an empty `<store-db>-wal` and a
   `<store-db>-shm` and leaves them behind (confirmed separately on a plain
   WAL database). Applied: section 4 now says so, and the rollback checks for
   leftover files with a directory listing instead of assuming none.
2. **The step 2 original-file hash was taken too early when the original has
   a live WAL** (scenario B). Applied: the rollback reference hashes are now
   taken in step 4, immediately before the move, one per file moved.
3. **Rollback checked the hash after opening.** In scenario C the hash before
   any open still matched, and only the open exposed (and made permanent) the
   damage. Applied: the rollback now lists the directory and stops while any
   `<store-db>`, `-wal` or `-shm` file is left, hashes the restored files
   before any open, and only then runs section 4.
4. **The backup-restore command did not set permissions.** The restored file
   was created 0644 under a default umask. Applied: both restore commands now
   run under `umask 077` on POSIX (or the step 2 `icacls` steps on Windows)
   with a 0600 check.
5. **The comparison target after a backup restore is the backup hash**, not
   the original's hash. Applied in the damaged-original path of 5.2 and in the
   DRAIN rollback.

Second run (corrected steps, same synthetic stores):

| Scenario | Result |
| --- | --- |
| A | **Pass.** Step 4 reference hash (main only; the backup had removed the sidecars that section 4 created) `56e0da2e8d445f6fa40fba152d829358bde99e4cd7f7ac5e8cb09bf62b1c463f` matches the restored file before and after opening. Report hash equals the pre-quarantine report. Integrity ok. Refused by current code. Backup restore under `umask 077`: mode 0600, sha256 equals the backup hash `f2b6909513de1fa806c10a06bd2292e782f418db9302f4584a2dd3196d0ccd59`, report matches. |
| B | **Pass** (was a hash failure). Step 4 reference hash `dff4c4cb506a1c8fd9096834d00d116373e49e08eac97fb67950179979878311`, taken after the backup folded the WAL in, matches the restored file before and after opening. Report hash equals the pre-quarantine report (`ece4145172c348acf3f0ec533d71c8190ce9c6cd03738619c251b50a72a7d9e6`). Backup restore: mode 0600, sha256 equals the backup hash `0da6a550875e43c7179e93ffa514b0b6dde6e2324bb294ae481820ec531a09d1`. |
| C | **Caught before any damage.** The listing showed the new store's `-wal` and `-shm` at the `<store-db>` names, so the rollback stopped before the quarantine files were moved back. The original stayed untouched in quarantine. |
| D | **Caught before any damage**, as C, with only the `-wal` left. |

Not rehearsed in the Linux run: Windows (rehearsed below), a real host, a real
store, a schema-1 writer still running during the move, and the DRAIN recovery
run.

#### Windows rehearsal (2026-12-19)

This closes the Windows item above for synthetic stores only. No real store was
opened, copied or read, no real host is qualified, and no disposition is
decided. Results are SHA-256 values and pass/fail lines only.

| Item | Value |
| --- | --- |
| Packet revision rehearsed | this branch at `e268a11abc6c184f77ffb397810290ae5ca69507` (steps unchanged by this run) |
| Environment | Windows 11, NTFS volume, Python 3.11.15, SQLite library 3.53.1 (via `sqlite3`); the `sqlite3` CLI is not installed, so the step 2 `.backup` was done with `sqlite3.Connection.backup`, which uses the same online-backup API |
| Section 4 script, extracted verbatim from this file | sha256 `d599e2177ae4a25b1cf28c9ee26305c8883c750cec36419e8e6e10c43ab0eaf3` |
| Rehearsal harness (not committed) | sha256 `23fdf65d23a5104b3aa6c69621a7c7d8179003baf82290685494489490939014` |

Each scenario built a fresh synthetic populated schema-1 store (WAL mode, fake
migration digest, so `digest_matches_pin=False` is expected, rows in the tables
section 4 reads) in a new temporary directory. The new store was written by a
child Python process that was killed without a checkpoint, so it kept a live
`-wal` and `-shm`. Files were moved with PowerShell `Move-Item` and `os.replace`
and listed as the steps say. The evidence directory was made owner-only with
`icacls <dir> /inheritance:r /grant:r "<operator>:(OI)(CI)F"` and read back with
`icacls`.

| Scenario | Result |
| --- | --- |
| A: clean original, steps 1 to 6 and rollback as written | **Pass.** The `icacls` read-back showed exactly one entry (the operator, `(OI)(CI)(F)`), and the backup inherited owner-only access. Backup report equals the pre-quarantine report. Restored main file sha256 `1da4790104281e22afcda0ae21e33c4bc40c3900fef1d71a9c0b9888ff01f9d8` equals the step 4 hash before and after a section 4 run. Report equals the pre-quarantine report (4 task rows), integrity ok. Backup restore plus `icacls` (single operator entry): sha256 equals the backup hash. |
| B: original with an un-checkpointed WAL from a killed writer | **Pass.** The step 2 backup folded the WAL in and removed the sidecars, so only the main file was moved. Step 4 hash taken after the backup, restored main sha256 `8a1a594dbb19523675ccf5334128fedd5c797fe990e65ef269b8a83a0b53196f`, matches. Report equals the pre-quarantine report (5 task rows including the WAL-only row), integrity ok. Backup restore hash equals the backup hash. |
| C: wrong rollback, only the new store's main file moved | **Hazard reproduced.** The new store's `-wal` and `-shm` stayed at the `<store-db>` names, and the packet's directory listing check stops on them. For the demonstration the original was copied back anyway: its hash was still the step 4 value before any open, and the section 4 report then showed the new store's 3 task rows instead of the 4 legacy rows, so it differs from the pre-quarantine report. The section 4 open is read-only, and the main file hash was unchanged afterwards; a read-write open (which would write the mix in) was not tried on Windows. |
| D: new store's `-wal` left behind at the `<store-db>` name | **Caught.** The listing check stops before the quarantine files are moved back, and the quarantined original stays byte-identical to its step 4 hash. |
| E: directory name containing a space, `#` and `%20` | **Pass.** The section 4 URI built with `Path.resolve().as_uri()` opens the right file, and the whole of A (backup, move, rollback, restore) gave the same result as A (restored sha256 equals the step 4 hash). A first attempt of the harness's own check used a hand-built `file:` URI with the same directory and failed with "no such table", which is the failure the section 4 comment warns about. |

Windows-specific observations:

1. **"Stop every process" does hold in practice.** With a connection still open
   on `<store-db>`, `Move-Item` failed with "The process cannot access the file
   because it is being used by another process", and `os.replace` of the open
   file raised `PermissionError` WinError 32. The file and its hash were
   unchanged. `os.replace` onto an open target raised WinError 5, also with no
   change. A killed writer process released its handles at once, and the move
   then succeeded.
2. **Section 4 leaves sidecars on Windows too.** A `mode=ro` run on a clean
   WAL store with no sidecars left `-wal` and `-shm` behind, as on Linux.
3. **No step needed correcting.** The `icacls` instruction is not wrong; the
   form above is one concrete command that satisfies it.

The damaged-file move-aside before a backup restore (section 5.2) and the
DRAIN rollback move-aside and absent-names check (section 5.3) were added after
these rehearsals and were not part of them. The later section 5.0 safeguards
and outbox disposition gate were also outside those runs. The spool steps of
section 5.0 (the drain command, the directory move and reconciliation after a
restore) were not rehearsed either; unit tests on synthetic stores cover the
drain and the reconciliation only.

The PowerShell form in section 4, the section 5.1 evidence forms and the
composition precondition in section 5.2 are later still and were not part of
the rehearsal. Checked afterwards on throwaway stores on Windows 11 only: the
section 4 script gave the same output and exit codes run as a file (Windows
PowerShell 5.1) and as the heredoc (Git Bash), and the section 5.1 (b) script
(Python 3.11.15 and 3.13.14, SQLite 3.53.1) left the main and WAL hashes of an
un-checkpointed original unchanged while the backup held the WAL-only rows.
The `sqlite3` CLI and POSIX were not tried.

The deadline in the section 5.1 (b) script was added later and checked on
2026-12-26 on throwaway stores (Windows 11, Python 3.11.15, SQLite 3.53.1).
Against a store held under an exclusive lock, in WAL and in rollback mode, the
earlier script was still waiting when it was killed after 50 seconds; this one
exited 1 after about 30 seconds. It finished beside a writer that kept
committing, kept the WAL-only row while leaving the original's main and WAL
hashes unchanged, refused an existing destination, and opened the right file
in a directory named with a space, `#` and `%20`. Section 5.2 steps 2 and 4
and the rollback were also run with it on an original that had an un-checkpointed WAL: the sidecars moved with the main file,
and every restored hash matched its step 4 reference before any open. The
`.timeout` form of the CLI command was not run, because the CLI is not
installed there.

Still not rehearsed (Windows and elsewhere): a real host, a real store, a
schema-1 writer still running during the move, antivirus or backup agents that
hold a handle briefly, a read-write open of a wrongly restored store on Windows,
the DRAIN recovery run, and `Move-Item` across volumes (the steps require the
same filesystem).

## 6. Decision matrix

| | Legacy rows kept | Controller usable on legacy store | New code needed | Reversible |
| --- | --- | --- | --- | --- |
| Refuse | Yes, in place | No | No | Nothing to reverse |
| Quarantine | Yes, in quarantine file | No (new empty store instead) | No | Yes, by moving files back |
| Drain | Yes | No | Reconciliation tooling | Partly |
| Migrate | Transformed | Yes | Yes, substantial | Undefined until designed |

## 7. Code rollback, independent of the choice

- Rolling code back below a recorded migration is refused at open ("newer");
  an older binary must be paired with a database it knows, or with the
  quarantine/backup file for that version.
- The module is not wired into any serving path; removing the composition that
  constructs it is the rollback today (contract section 10).
- Never delete a controller database holding `active` leases or `reconcile`
  tasks; export it first.

## 8. Operator decision checklist (blank)

Acceptance itself follows the operator review procedure linked in section 1.
An agent cannot complete this checklist for the operator.

| Field | Entry |
| --- | --- |
| Store identifier (operator's own label, no host or path) | |
| Reviewed code revision (full SHA) | |
| Section 4 detection run at (UTC) | |
| Detection class (migrated / empty schema-1 / populated schema-1 / other) | |
| Rows per table (tasks, leases, idempotency, outbox, audit, maintenance_owner) | |
| `active` leases / `reconcile` tasks / unpublished outbox events | |
| Schema-1 writer confirmed stopped (how verified) | |
| Online backup taken (hash recorded in evidence folder: yes/no) | |
| Chosen option (refuse / quarantine / drain then ___ / migrate) | |
| If migrate: reviewed code revision that implements it | |
| Legacy replay identities: abandoned / held (circle one) | |
| Unpublished outbox: zero / delivered and reconciled / nondelivery explicitly accepted / held under REFUSE | |
| Private outbox manifest and acknowledgment or nondelivery acceptance reference | |
| Rollback commands rehearsed on a copy (yes/no, date) | |
| Evidence folder reference (non-secret) | |
| Operator non-secret identity and UTC acceptance time | |
| Bounded acceptance statement | |
| Open items carried (R4/R5 host qualification, R6 review, C6) | |

## 9. Out of scope

No merge or deployment; no serving or governed-flag change; no claim that any
host is qualified; no change to Doc 68, to the review procedure, or to code.
Hosted CI does not substitute for real-host evidence.
