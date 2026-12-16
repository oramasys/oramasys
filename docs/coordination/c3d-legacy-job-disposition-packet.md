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
backup copy (see option 2 step 2). A WAL-mode database opened `mode=ro` may
still need its `-wal`/`-shm` files to be readable; if the open fails, use the
backup copy rather than loosening the mode.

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

### 5.1 Option REFUSE (supported today)

- Meaning: leave the populated store exactly as it is and keep running the
  refusal. The controller composed against it cannot open it.
- Preconditions: none beyond section 4 classification.
- Steps: record the section 4 output and the code revision in `<evidence-dir>`.
  Take no action on the store.
- Evidence to keep: section 4 output with UTC time, code SHA
  (`git rev-parse HEAD` of the deployed `oramasys` revision), SHA-256 of
  `<store-db>` (`sha256sum <store-db>`, read-only).
- Risks: the controller cannot serve claims on this store. Legacy rows stay
  unresolved. No risk of data loss.
- Rollback: none needed. Nothing changed.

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
- Steps (**OPERATOR-RUN**):
  1. Stop every process that has `<store-db>` open. Confirm with the host's
     own process/handle tooling.
  2. Record `sha256sum "<store-db>"` of the original main file now, with
     nothing holding it open (the original-file hash used by rollback).
     Then prepare an owner-only destination **before** writing the backup,
     because the backup contains receipt bodies and lease tokens: on POSIX,
     `umask 077`, create `<evidence-dir>/<run-id>` with mode 0700, and
     confirm the backup file ends up 0600; on Windows, create the directory
     and use `icacls` to remove inherited access and grant only the operator
     account before the backup is written. Verify the permissions, then take
     an SQLite online backup (not a file copy while WAL is active; claim
     contract section 11):
     `sqlite3 "<store-db>" ".backup '<evidence-dir>/<run-id>/controller-pre-quarantine.db'"`
  3. Verify the backup read-only: re-run the section 4 script against the
     backup and compare counts; record `sha256sum` of the backup separately
     from the original-file hash in step 2. A SQLite backup is a new file and
     can differ byte-wise from its source, so the two hashes are never
     compared to each other.
  4. Move the original aside **with its sidecar files**, same filesystem:
     `mv "<store-db>" "<store-dir>/quarantine-<run-id>.db"`, and likewise
     `<store-db>-wal` and `<store-db>-shm` if present. Keep owner-only
     permissions (directory 0700, file 0600 on POSIX).
  5. Start the controller composition against `<store-db>` (now absent). The
     store creates itself empty at version 2.
  6. Verify read-only: section 4 script on the new file shows versions 1 and 2
     with matching pins and zero rows in the six legacy tables.
- Evidence to keep: backup path and hash, quarantine path, before/after
  section 4 outputs, list of abandoned idempotency keys and tasks (counts at
  minimum; key names only if the operator decides they are not sensitive),
  UTC times.
- Risks: callers retrying a legacy idempotency key get a fresh claim path
  instead of the original receipt; legacy `reconcile` tasks and `active`
  leases are no longer visible to the controller; clock high-water mark
  restarts on the new store (a backward clock step relative to the old store
  is not guarded across the move); an audit trail split across two files.
- Rollback (**OPERATOR-RUN**): require every process holding the database
  (controller, expiry worker, any tool) to stop and confirm with the host's
  process/handle tooling. Then move the new store's main file **and** any
  `<store-db>-wal` and `<store-db>-shm` sidecars together to matching
  `<store-dir>/rejected-<run-id>.db`, `rejected-<run-id>.db-wal` and
  `rejected-<run-id>.db-shm` names (do not delete them). Only after the new
  store has no file left at the `<store-db>` names, move
  `quarantine-<run-id>.db` and its sidecars back to `<store-db>`. A stray
  new-store WAL left beside the restored original would be replayed into it
  and return the new store's rows. Run the section 4 script and compare with
  the pre-quarantine output; compare `sha256sum "<store-db>"` with the
  original-file hash recorded in step 2 (never with the backup hash). The
  restored store is populated schema-1 again and is refused by current code,
  which is the original state. If the original file is damaged, restore from
  the online backup with `sqlite3 <backup> ".backup '<store-db>'"` to a path
  that does not exist yet.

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
  section 5.2 step 2 owner-only backup first; resolve expired leases (below);
  decide each `reconcile` task by
  an operator reconciliation decision recorded in `<evidence-dir>`; confirm
  by repeated section 4 runs that the counts are stable. Waiting alone does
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
  reviewed for this purpose; none is shipped here, so without one drain stops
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
- Rollback: drain by waiting changes nothing in the file. If reconciliation
  decisions were applied by some external means, restore the section 5.2 step 2
  backup taken before drain started (take one first).
  Restore command (**OPERATOR-RUN**; the controller is stopped and nothing
  has `<store-db>` open; target a path that does not exist yet, so move a
  damaged `<store-db>` and its sidecars aside first, as in section 5.2 step 4):
  `sqlite3 "<evidence-dir>/<run-id>/controller-pre-quarantine.db" ".backup '<store-db>'"`
  then re-run the section 4 script and compare counts and `sha256sum` with the
  pre-drain record.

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
| Rollback commands rehearsed on a copy (yes/no, date) | |
| Evidence folder reference (non-secret) | |
| Operator non-secret identity and UTC acceptance time | |
| Bounded acceptance statement | |
| Open items carried (R4/R5 host qualification, R6 review, C6) | |

## 9. Out of scope

No merge or deployment; no serving or governed-flag change; no claim that any
host is qualified; no change to Doc 68, to the review procedure, or to code.
Hosted CI does not substitute for real-host evidence.
