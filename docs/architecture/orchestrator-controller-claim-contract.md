# Orchestrator Controller Claim Contract (v2, executable)

> **Status:** partial implementation of register rows C2 (v2 claim contract part),
> C2a, C3, C3a, C3b and C3c in `src/orama/orchestrator_controller/`. Not reviewed,
> not deployed, not activated; no serving path composes it. C3d (security review,
> legacy-job disposition, rollback and operational runbook acceptance) is **not closed**.
> **Normative design:** [doc 68](https://github.com/diazMelgarejo/orama-system/blob/main/docs/v2/68-orchestrator-controller-satellite.md)
> §1–§4, §8–§11 and invariants IC-1 … IC-29; claim kind mapping in
> [doc 69 §7](https://github.com/diazMelgarejo/orama-system/blob/main/docs/v2/69-agent-envelope-standard.md).
> **Module index:** [orchestrator-controller-invariants.md](orchestrator-controller-invariants.md).
> **Ratified scope:** D1 (2026-11-06) — automatic stale-claim release belongs to
> the v2 Controller only, under explicit expiry and fencing in the authoritative
> claim transaction. PT remains manual.

This document turns doc 68 into an executable protocol for the first internal
module. Where doc 68 leaves a choice open, this contract records the narrower
reading and says so. Doc 68 stays normative; if the two disagree, doc 68 wins
and this file is corrected.

Job-claim leases here are **not** the execution run leases in
`src/orama/graph/execution_guard.py`. Those fence one graph run's scheduler; these
fence one principal's claim on one declared job. The two share no table, epoch
or token.

## 1. Surfaces

| Surface | Module | Who calls it |
| --- | --- | --- |
| Request envelope and canonical digest | `envelope.py` | the controller service |
| Refusal vocabulary | `refusals.py` | every layer |
| Reviewed migrations | `migrations.py` | the store, at open |
| Authoritative SQLite state | `store.py` | the controller service and the expiry worker only |
| Telos and Phylax ports, fail-closed defaults | `ports.py` | composition (scripts, tests) supplies adapters |
| Request admission pipeline | `service.py` | the composing application |
| Opt-in expiry worker | `expiry.py` | an operator or composition, explicitly |
| Redaction and outbox publisher | `outbox.py` | composition, explicitly |

Importing the package starts nothing: no thread, no timer, no database, no
network. No install-time entry point exists.

## 2. Records

One controller-owned SQLite database (WAL, `synchronous=FULL`, private `0600`
file in a `0700` directory via `prepare_private_store`). Schema version 1:

| Table | Purpose |
| --- | --- |
| `schema_migrations` | applied migration version, name and reviewed SHA-256 digest |
| `replay_tokens` | private, one-use claim retry token, deleted durably when delivered |
| `controller_meta` | random opaque `store_id`; controller clock high-water mark |
| `tasks` | `task_id`, `state`, `version`, `source_ref`, `expected_base_sha`, `payload_digest`, `effect_class`, `result_digest`, `failure_class` |
| `leases` | `lease_id`, `task_id`, `principal_id`, `token_digest`, `fence`, `issued_at`, `expires_at`, `state` |
| `idempotency` | claim-scope key `(principal_id, operation, idempotency_key)`, `request_digest`, committed receipt |
| `outbox` | `sequence`, `event_id`, `kind`, `redacted_payload`, `payload_digest`, `published_at` |
| `audit` | `event_id`, `actor`, `action`, `outcome`, `lineage`, `policy_version`, `occurred_at` |
| `maintenance_owner` | one expiry-worker owner per database: `owner_id`, `epoch`, `expires_at` |

A partial unique index allows at most one `active` lease per task.

### Reviewed migrations

Each migration is a tuple of SQL statements with a SHA-256 digest. The module
holds `REVIEWED_MIGRATION_DIGESTS`; a migration whose digest is absent from that
map is refused before it runs. Opening a database refuses when an applied
migration's recorded digest differs from the reviewed one, or when the database
records a version newer than this code knows. Adding a migration therefore
requires changing the statements and the reviewed digest together, which is the
review point. Migrations run inside `BEGIN IMMEDIATE`, one per transaction.

## 3. States and transitions

Task states: `pending`, `claimed`, `completed`, `failed`, `reconcile`.
Lease states: `active`, `completed`, `released`, `failed`, `expired`.

| Operation | Caller | Preconditions (all inside one `BEGIN IMMEDIATE`) | Effect | Version |
| --- | --- | --- | --- | --- |
| `claim` | principal | task `pending`; `expected_task_version` equals stored version; source line equals stored | new `active` lease, `fence` = new version, expiry = now + TTL; task `claimed` | +1 |
| `renew` | lease holder | lease `active`, same principal, token matches, lease fence equals task version, now < expiry, version matches | expiry = now + TTL | unchanged |
| `complete` | lease holder | as `renew`; `result_digest` present | lease `completed`; task `completed` with `result_digest` | +1 |
| `release` | lease holder | as `renew` | lease `released`; task `pending` | +1 |
| `fail` | lease holder | as `renew`; closed `failure_class` | lease `failed`; task `failed` | +1 |
| `recover-expired` | controller expiry worker only | current maintenance owner and epoch; lease `active`, expiry ≤ now, lease fence equals task version, task `claimed` | lease `expired`; task `pending` (pure) or `reconcile` (external effects) | +1 |

`completed`, `failed` and `reconcile` are terminal for this slice. Doc 68 lets
`release` name a terminal disposition; this contract takes the narrower reading
and `release` always returns the task to `pending`. A handoff is `release` then a
fresh `claim` by the next principal with its own capability (doc 68 §4.3).

Tasks are declared in-process by the composing application through
`ControllerStore.declare_task`. Re-declaring identical content is a no-op;
different content for an existing `task_id` is refused. A network-facing task
submission authority is outside this slice.

## 4. Request envelope and idempotency

The claim kind panel is the doc 68 §4.2 request. Unknown fields are refused
(`extra="forbid"` semantics); required fields carry no default. Fields:

| Field | Rule |
| --- | --- |
| `schema_version` | exactly `"1"` |
| `operation` | `claim`, `renew`, `complete`, `release`, `fail` |
| `task_id`, `principal`, `idempotency_key` | opaque identifiers: `[A-Za-z0-9][A-Za-z0-9._-]{0,127}` that do not look like topology (§8 scan) |
| `expected_task_version` | integer ≥ 1 |
| `source_ref` | opaque reviewed ref, 1–200 chars, no leading `/` or `~`, no `\`, no `..` |
| `expected_base_sha` | 7–40 lowercase hex (doc 69 §6) |
| `capability_proof` | opaque; consumed by the Phylax port only; never stored, logged or emitted |
| `lease_id`, `lease_token` | required for lease-bound operations, forbidden for `claim` |
| `result_digest` | 64 lowercase hex, `complete` only |
| `failure_class` | `worker_error`, `source_mismatch`, `abandoned`, `timeout`; `fail` only |
| `lineage` | optional; keys `on_behalf_of`, `prior_agent`, `prior_agent_status`, `takeover`, `superseded_ref` |
| `correlation_task_id`, `actor_principal_id` | optional projections; exact equality with `task_id` / `principal` |
| `correlation_round_ref` | optional round projection; when present, the injected RoundResolver must return exactly one canonical record whose `round_id` equals it, else `400` (`round.resolver_absent`, `round.not_unique`, `round.resolution_failed`, or `envelope.projection_mismatch`) |

**Claim-scope idempotency (IC-12, IC-13).** The key is
`(principal_id, operation, idempotency_key)`. The request digest is SHA-256 over
canonical JSON of every covered field: all fields above except
`capability_proof` and the projections; `lease_token` is covered by its SHA-256
digest. An identical replay returns the frozen committed outcome, marked
`replayed`. Attempt 1 returns the token; exactly one fully admitted retry may
return it, and later attempts return no token. Consumption commits before return;
a lost retry response does not replenish the allowance. The same key with a different digest is refused `409
idempotency.key_reused`. Only committed transitions create idempotency records;
a refusal changes no claim state, so a retried refused request is evaluated
afresh. Workflow-scope idempotency is the application's and shares no table.

Replay still passes transport and capability checks first: a revoked principal
cannot read back an earlier receipt.

## 5. Fencing, expiry and the clock rule

- **Lease token.** 256 random bits (`secrets.token_urlsafe(32)`). `leases` stores
  only its SHA-256; comparison is constant time. The token-free outcome is kept
  in idempotency and the one-use retry token in a separate private table. It
  never enters `audit`, `outbox`, or receipt repr.
- **Fence.** A lease's `fence` is the task version its claim produced. Every
  later transition increments the version, so a lease whose fence differs from the
  current version is stale, whatever its token.
- **Controller clock (IC-18).** The controller's injected clock is the only time
  source; a client never declares expiry. The effective time is
  `max(clock(), stored high-water mark)` and the mark advances in the same
  transaction, so a backward clock step cannot revive a lease.
- **Expiry rule.** A lease is expired when effective now ≥ `expires_at`. Every
  lease-bound operation requires now < `expires_at`. A late or partitioned worker
  is therefore refused `409 lease.expired` even before a sweep runs, and
  `409 lease.not_active` or `409 lease.fenced` after one.
- **Renewal racing expiry.** Renewal and recovery both run in `BEGIN IMMEDIATE`.
  Recovery re-reads the lease and uses compare-and-set updates
  (`WHERE lease_id = ? AND state = 'active' AND expires_at <= ?` and
  `WHERE task_id = ? AND version = ? AND state = 'claimed'`), so whichever commits
  first wins and the other observes the committed state.

## 6. Recovery and uncertain effects

Doc 68 IC-16 forbids reissuing work merely because a client timed out. Each task
is declared with an `effect_class`:

- `pure` — no external effects; an expired lease returns the task to `pending`.
- `external` — may have caused external effects; expiry cannot prove that none
  happened, so the task moves to `reconcile`. It is never reissued and never
  reported as success. Resolving it needs a reconciliation decision that is
  outside this slice (owner-held under C3d).

The expiry worker (`ExpiryWorker`) is opt-in. `start()` acquires the
`maintenance_owner` row for this database (refused `worker.owner_conflict` while
another owner's row is live), `status()` reports state and counters, and
`stop()` cancels between sweeps, waits for the current transaction, and releases
the owner row. Each sweep processes at most `batch_limit` leases in one
transaction that also verifies and extends the owner row; a worker whose owner
epoch was superseded is refused `worker.fenced` and stops. A repeated sweep finds
nothing to do. A crashed owner's row expires after its TTL, after which a new
worker may start.

## 7. Admission order and refusal vocabulary

Every request passes, in this order, before any task or idempotency row is read:

1. envelope validation and task/principal projection equality (IC-28) → `400`;
2. Telos transport attestation via `TransportVerifier` → `401`;
3. the optional Doc 69 header through the injected `HeaderValidator` (IC-29), so an
   unverified caller cannot drive the validator → `400`;
4. round projection through the injected `RoundResolver` (IC-28) → `400`;
5. Phylax capability via `CapabilityVerifier`, then the controller re-checks the
   decision's principal, operation, task scope, audience and expiry → `401`/`403`;
6. the store transaction (idempotency, task, lease, version) → `404`/`409` or a receipt.

Default ports deny everything. A port that raises is treated as a denial.

Round projections (IC-28) are resolved through the injected RoundResolver after
transport verification and before capability or state lookup. A missing resolver,
zero or many canonical records, a resolver failure, or a canonical id that differs
from the projection refuses `400` without calling capability or mutating the store.
Every failure the resolver raises, including a `ClaimRefused` carrying another
stage's code, is reported as `round.resolution_failed` in the response and in the
audit row, so the resolver cannot emit a transport, capability or store code.
An unverified transport is refused first, so it cannot probe which round records
exist. **Operator decision 2026-12-24:** the distinct round refusal codes are
accepted. A transport-verified caller without a capability may learn whether a
round id it names resolves to exactly one record, and whether a resolver is
installed and working. No record content is returned and no authority is granted.
The resolver
runs before the capability check, as doc 68 IC-28 requires, so one uniform code
would still not hide existence.

**2026-11-06 operator-confirmed timing rule (CL-1).** The controller samples
an aware clock again after capability verification and propagates the verified
expiry through `Admission.expires_at`. Under the SQLite write lock, before
idempotency or task lookup, effective controller time must remain strictly
less than that deadline. Expiry refuses the mutation; safe denial audit and
clock-highwater writes remain required. This capability deadline is distinct
from the claim's lease expiry and never authorizes a missing capability. The service
samples `verified_at` after verification; if a positive maximum admission age is
configured, the same final boundary rejects an admission at or past that age.
No maximum age is chosen by default.

Admission age, when configured, is bounded from before capability verification using
process monotonic time, including verification and transaction wait. The wall-clock
expiry and high-water checks still apply; a backward step observed during verification
or an effective time earlier than verification is refused. No default age is selected.
The monotonic stamp is in-process admission data, not a persisted or cross-process token.


| Code | Status | Meaning |
| --- | --- | --- |
| `envelope.invalid` | 400 | malformed, missing or unknown field |
| `envelope.projection_mismatch` | 400 | projected task/principal differs from canonical value |
| `header.missing_validator` | 400 | a header was supplied without an injected validator |
| `header.invalid` | 400 | the injected validator rejected the header or returned a mutable value; Core's profile is stricter about IDs than this contract, so a dotted or credential-like ID (`job.alpha`, `token-rotation`) is refused once a header is attached |
| `round.resolver_absent` | 400 | a round projection was supplied without a `RoundResolver` |
| `round.not_unique` | 400 | zero or many canonical round records |
| `round.resolution_failed` | 400 | the round resolver raised any error, including a `ClaimRefused` carrying another stage's code, returned a value that is not a record sequence, or returned a record whose `round_id` is missing or cannot be read |
| `transport.unverified` | 401 | no Telos attestation, or verification failed |
| `capability.missing` | 401 | no proof presented |
| `capability.invalid` | 401 | proof rejected |
| `capability.unverifiable` | 401 | verifier absent, failing or returned an unusable decision |
| `capability.expired` | 401 | decision expired at controller time |
| `capability.revoked` | 401 | principal or proof revoked |
| `capability.insufficient` | 403 | operation, task scope or audience not covered |
| `capability.principal_mismatch` | 403 | proof bound to another principal |
| `lease.principal_mismatch` | 403 | lease belongs to another principal |
| `lease.token_invalid` | 403 | lease token does not match |
| `task.unknown` | 404 | no such declared task (extension; see below) |
| `task.already_claimed` | 409 | task is claimed |
| `task.not_claimable` | 409 | task is terminal or held for reconciliation |
| `task.version_conflict` | 409 | stale `expected_task_version` |
| `task.source_mismatch` | 400 | source line differs from the stored task; repeating the same request cannot succeed (operator decision, 2026-12-24) |
| `lease.unknown` | 409 | lease id not found for this task |
| `lease.not_active` | 409 | lease already ended |
| `lease.fenced` | 409 | lease fence differs from current task version |
| `lease.expired` | 409 | controller clock passed the lease expiry |
| `idempotency.key_reused` | 409 | same claim-scope key, different request digest |
| `controller.busy` | 503 | write lock not obtained, disk full, or a refusal record could not be saved; no claim state changed |
| `task.declaration_conflict` | 409 | `declare_task` content differs for an existing id |
| `worker.owner_conflict` | 409 | another live expiry-worker owner |
| `worker.fenced` | 409 | expiry worker's owner epoch is superseded |

IC-24 names 400/401/403/409. `404 task.unknown` and `503 controller.busy` are
additions recorded here: both are determinate refusals that change no state.
No path returns a generic success for an indeterminate outcome.

Refusals after a transport is verified are audited one by one with the opaque principal (or `unknown`), the
operation and the code; proof material and lease tokens never enter the audit
row (IC-25).

Refusals before a transport is verified are different, because an unknown caller
could repeat them at will and fill the audit table or the spool. This covers
`transport.unverified` and every malformed body (stage 1). **Operator decision
2026-12-24:** they get one audit record per store, not one per request. The caller
still gets the same refusal code each time. The record uses an event id that is
fixed until the next review. It is always saved to the spool first (below) and
then imported, so the limit holds across processes, restarts and the spool, and
repeats write nothing and wait for no writer. Processes that start at the same
moment can each save one record. A saved file is never overwritten: the later process
adds a random part to its file name, and the import gives each record its own number
and review. If a new record cannot be saved (a full or unsafe spool), the
caller gets `controller.busy`. A repeat whose record is already in `audit` saves
nothing and gets its normal refusal, also with a full or unsafe spool.

`ControllerStore.unverified_refusals` returns the waiting record, always from
`audit`, where it can no longer change. Before it says that nothing waits, it imports every
shared record still in the spool, or refuses `controller.busy`. It also returns how many repeats this store instance left out; that count is in memory only.
`ControllerStore.review_unverified_refusals` takes the event id and the digest the
operator looked at, records the review as its own audit row and allows one new record.
It does nothing for any other record. The digest is a SHA-256 over the store id and
every column of the audit row, `lineage` and `sequence` included. Both are compared inside the write transaction. A
store restored from a backup can use an event id again, so the event id alone does not
say which record the operator saw.

The fixed event id has two halves: one names the store, the other is a number that
goes up by one per record. A review has its own audit row, with the same number and the
reviewed event id in its outcome (`reviewed:<event-id>`). A record waits until that
review row exists, and a new refusal gets the next number only when no record waits.
Both answers come from one read of `audit`, so a record that another process imports at
that moment is not stepped over.
There is no separate counter that a restored backup could turn back, so records from a
newer spool wait as soon as any write imports them, in any order. A record whose number the store has already given to a different record
is audited under the next unused number and waits as well. Its `lineage` then holds the
event id it was saved with (`spooled_as`), so a second copy of it is ignored. If several wait, the newest is shown first. A record is shown again only when the backup lacks its review.

Two saves can be equal in every field, the time included. So each save of this record
puts a random `save_id` (32 lowercase hexadecimal digits) into the file's content. The
file name does not identify a save, because a file can be renamed. The audit row keeps
the value in `lineage`: `{"save_id":"<save-id>"}`, or for a record under a later number
`{"save_id":"<save-id>","spooled_as":"<event-id>"}`. A file is a copy of an audited
record only if the fields, the `save_id` and the saved event id are all the same. Files
and rows without `save_id`, from earlier code on this branch, are compared by their
fields as before; their `lineage` is empty or holds only `spooled_as`. A file with a
`save_id` and a row without one, or the reverse, are never the same save, so both are
kept. A `save_id` in another form makes the file bad. Earlier code treats a file with a
`save_id` as bad and moves it to `rejected`, so all processes that share a store must
run the same code.

The one record names the first refusal only, and its principal is a claim nobody
verified. A malformed body can use the allowance before a `transport.unverified`
does. Who sent the repeats must come from the transport's own logs. Callers with a
verified transport are not limited here: each of their later refusals is audited.

A refusal that cannot get the write lock is kept as one file in a private spool,
the directory `<store-db>.refusal-audit-spool`. An operation name that is not an
identifier of at most 64 characters is audited as `unknown`. Only a record the
drain will accept is spooled; otherwise (for example a clock before 1970) the
caller gets `controller.busy`. A commit that reports an error may still be durable, so
the file keeps the event id and time of the failed write and is not audited twice. The
files are chosen before the write transaction
begins, so no directory is listed under the write lock. Each write transaction
reads at most 32 spooled files and moves their records into `audit`. The writer
saves at most 4 KiB per file; the reader accepts up to 64 KiB, because earlier code
on this branch could save longer records. A file over that limit, one with bad
content, or one naming another store, is moved into the spool's `rejected`
subfolder under its name plus a random suffix; nothing there is deleted or
overwritten. A file that cannot be read just now stays and is retried.
`ControllerStore.drain_refusal_spool` repeats bounded transactions until no
importable record is left and reports how many remain, how many are in
`rejected` and how many other entries (such as temporary files) the spool holds;
opening the store alone does not empty a large spool.

The spool holds about 10,000 entries, including temporary files left by a
crash and the files in `rejected`. The limit is approximate: writers that check at
the same moment can each go over it by one record. A `rejected` folder that is linked
or not private is not counted; the refusal returns `controller.busy` instead. At that limit a refusal that needs the spool returns
`controller.busy`; no audit record is deleted to make room. **Operator decision
2026-12-24:** both the limit and this answer are confirmed.

Draining never empties `rejected`. If bad files accumulate there, room returns only
when the operator has reviewed them and moved them to an archive outside the spool,
or removed them. The disposition packet gives the steps ("Restoring room in a full
spool").

Known limits: files that cannot be imported (unreadable, unmovable, temporary or
unrelated) count towards the limit and lengthen the listing made before the write
lock. It delays the calls of that store instance, not writers in other
processes. The host owner must watch the spool.

## 8. Outbox and egress

The task mutation, its audit row and its outbox row commit in one transaction.
Outbox payloads are built from an allowlist (`event_id`, `kind`, `task_id`,
`task_version`, `state`, `lease_id`, `disposition`, `failure_class`,
`occurred_at` as integer microseconds, `lineage`) and then scanned for topology
fragments (absolute or home paths, backslashes, IPv4/IPv6 literals, `localhost`, `.local`/`.lan`/
`.internal`/`.home` hosts, `host:port`); a match aborts the transaction. The same
scan rejects topology-shaped identifiers at intake, so in practice the outbox scan is
defense in depth. Each row carries the payload digest and the allowlist digest; the
publisher refuses a row whose digests no longer match (IC-23 partial).

`OutboxPublisher.publish_pending` reads pending rows in sequence order, hands
each to an `EventSink`, and marks it published only after the sink returns.
Delivery is at least once; consumers deduplicate by `event_id`. The publisher
and the mark touch only `outbox.published_at`. No controller API ingests events,
so duplicated, reordered or forged events cannot create, renew, complete or
release a claim (IC-5).

## 9. IC-by-IC mapping

Tests live under `src/tests/orchestrator_controller/`.

| IC | Coverage in this slice | Evidence |
| --- | --- | --- |
| IC-1 | Partial: only this package writes the claim tables; SQLite transactions serialize concurrent controller instances; database files are 0600 in 0700 directories and another OS user is denied (that test needs passwordless sudo, skips otherwise, and passes on the Ubuntu CI runners). Same-user process isolation and the installed service identity remain C3d and C6–C8. | `test_conformance.py::test_ic1_*`, `test_ic27_*` |
| IC-2 | Covered: an `availability` field is refused and leaves every table unchanged; no liveness input exists. | `test_conformance.py::test_ic2_*` |
| IC-3 | Covered for missing, invalid, unverifiable, expired, revoked and insufficient proof. | `test_ports.py` |
| IC-4 | Covered: denials precede task lookup (unknown task still yields `401`; store spy untouched). | `test_ports.py::test_ic4_*` |
| IC-5 | Covered: replayed, reordered and forged events cannot mutate state. | `test_outbox.py::test_ic5_*` |
| IC-6 | Covered: a verified transport alone never authorizes; capability requests carry no topology. | `test_ports.py::test_ic6_*` |
| IC-7 | Covered with Core: claim envelope required fields carry no default; the Core claim-header validator enforces Tier U with no defaults, injected through `HeaderValidator`. | `test_envelope.py`; Core `test_agent_envelope.py` |
| IC-8 | Covered with Core: unknown fields refused; the Core validator requires explicit Tier C declarations under forbid-unknown. | `test_envelope.py`; Core `test_agent_envelope.py` |
| IC-9 | Covered with Core: the Core validator requires lineage when author and actor differ. The controller persists supplied lineage in audit and outbox. | `test_conformance.py::test_lineage_*`; Core `test_agent_envelope.py::test_lineage_*` |
| IC-10 | Covered: a handoff successor needs its own capability; lineage grants nothing. Core keeps author credit and an unknown author separate from the actor. | `test_ports.py::test_ic10_*`; Core `test_agent_envelope.py::test_ic10_*` |
| IC-11 | Covered: one transaction decides a claim; ten-worker races in threads and processes. | `test_store.py`, `test_conformance.py::test_ten_worker_*` |
| IC-12 | Covered: claim scope is principal + operation + key; no workflow table exists. | `test_store.py::test_ic12_*` |
| IC-13 | Covered: same outcome replays; one admitted retry may receive its token; changed content refused. Doc 68 wording accepted by the contract owner on 2026-12-22 (orama-system#546). | `test_store.py` |
| IC-14 | Covered: stale version returns `409` with state unchanged. | `test_store.py` |
| IC-15 | Covered: lease token, principal, fence and expiry required for every lease-bound operation. | `test_store.py`, `test_expiry.py` |
| IC-16 | Covered: client timeout replays rather than reissues; external-effect expiry is held in `reconcile`. | `test_expiry.py`, `test_conformance.py` |
| IC-17 | Covered: reopen preserves pending outbox and never reissues an unexpired lease, including after process kill. | `test_outbox.py`, `test_conformance.py::test_ic17_*` |
| IC-18 | Covered: no client operation expires a lease; recovery needs the maintenance owner; clock high-water rule. | `test_expiry.py` |
| IC-19 | Partial (GAP): source line required and a mismatch refused `400` on every lease operation. The claimant-side proof that `git rev-parse HEAD` equals `expected_base_sha` in a fresh worktree before editing exists only in a test-local worker class; no production claimant implements it. | `test_store.py::test_source_line_mismatch_is_refused`; `test_conformance.py::test_ic19_*` |
| IC-20 | Not in this slice: legacy-job disposition is owner-held under C3d. | — |
| IC-21 | Covered: allowlisted payloads; proof and token absent from audit and outbox. | `test_outbox.py::test_ic21_*`, `test_ports.py::test_ic25_*` |
| IC-22 | Partial (GAP): paths, drive letters, IP literals, host-and-port pairs, the loopback name and local-domain suffixes are refused at intake and by the egress scan, and published controller and C3d documents are scanned. A bare hostname without a local suffix is not detected, so it can reach receipts and events as a `task_id`; an input contract or another control must close this. | `test_outbox.py::test_ic22_*` |
| IC-23 | Covered with Core: payload and allowlist digests on outbox rows; the Core header carries a digest over every panel, `redaction.allowlist_digest` and frozen values. | `test_outbox.py`; Core `test_agent_envelope.py::test_tamper_*` |
| IC-24 | Covered: vocabulary in §7; no generic success. | `test_ports.py`, `test_store.py` |
| IC-25 | Covered: denials audited without proof material; callers without a verified transport share one record until an operator reviews it (operator decision 2026-12-24). Under write contention the refusal keeps its code and its audit record is spooled privately and written by a later write transaction (at most 32 spooled files each, chosen before the write lock, also after reopen; `drain_refusal_spool` empties a backlog and reports what is left, including temporary files); bad or foreign files are set aside in `rejected`; if it cannot be spooled in a form the drain accepts the caller gets `controller.busy`. The spool holds about 10,000 entries; at the limit the caller also gets `controller.busy`. | `test_ports.py::test_ic25_*` |
| IC-26 | Covered: import scan allows stdlib, this package and `orama.graph.private_store` only; no PT, Phylax, Telos or Core imports (the header validator is injected). Doc 68 wording accepted by the contract owner on 2026-12-22 (orama-system#546). | `test_conformance.py::test_ic26_*`, `test_ic29.py::test_controller_package_does_not_import_core` |
| IC-27 | Covered: the sanctioned application adapter composes through ControllerService and renders read-only views; no other module touches the store; the adapter imports no store/SQLite/outbox/expiry and issues no writes. | `test_conformance.py::test_ic27_*` |
| IC-28 | Covered: task and principal projections reject before capability lookup; after transport verification, a round projection requires a resolver, exactly one canonical record and an exact id match before capability or state lookup. | `test_ports.py::test_ic28_*`, `test_conformance.py::test_ic27_*` |
| IC-29 | Covered: an optional header is validated by an injected callable after transport verification, excluded from the digest, and the in-process tests pass with a Core-validated header attached. The controller keeps a detached, recursively immutable snapshot of the header. The four subprocess workers are covered only from the test commit `a6d7672`; earlier runs did not cover them. Without Core on the path the IC-29 runner skips, unless `C3C_REQUIRE_IC29=1` makes that a failure; CI sets it in the `C3c header candidate` workflow. | `test_envelope.py`, `test_ic29.py` |

### Doc 68 §10 acceptance mapping

| Criterion | Evidence |
| --- | --- |
| Concurrent claims produce exactly one active lease | `test_conformance.py::test_ten_worker_*` (one controller, ten connections, ten processes) |
| Same idempotency request replays; changed reuse rejected | `test_store.py` |
| Stale source line, lease, capability or version cannot mutate | `test_store.py`, `test_ports.py`, `test_expiry.py` |
| Restart preserves pending outbox; no unexpired lease reissued | `test_outbox.py`, `test_conformance.py::test_ic17_*` |
| Gossip replay cannot create, renew, complete or release | `test_outbox.py::test_ic5_*` |
| Unauthorized, revoked, expired fail closed and are audited without proof | `test_ports.py` |
| Event egress is redacted; topology scans clean | `test_outbox.py` (published-document topology scan included; a bare hostname without a local suffix is not detected, IC-22; portable-memory scan still open) |
| Testable without v1 runtime repositories | `test_conformance.py::test_section10_*`, `test_ic26_*` |

## 10. Rollback (draft, C3d not closed)

The module is not wired into any serving path, so rollback today is removing the
composition that constructs it. Migration 2 permits only an empty schema-1 store;
a populated legacy store is refused without cleanup until an accepted cutover
disposition resolves replay identities and allowance. An already-open schema-1 writer
can still write after the empty-store check: new replay code discards inline receipt
tokens and discloses only a separately stored, atomically consumed retry token.
This protects that replay path only. Such a writer can still mutate tasks, leases,
idempotency, outbox, audit and maintenance ownership using its old rules; it is
not fenced by migration 2. A writer-quiescence or fencing policy and the
cross-version disposition remain owner decisions before cutover. The wire schema remains 1;
this migration does not select cross-version readback or drain. The database is
controller-owned and additive;
rolling code back to a revision without a migration it recorded is refused at
open (newer schema). Do not delete a controller database that holds `active`
leases or `reconcile` tasks: export it for reconciliation first. No PT state is
read or written, so v1 coordination is unaffected by rollback.

## 11. Operational runbook (draft, C3d not closed)

- Start the expiry worker only by explicit composition; one per database.
- `status()` reports `running`, `stopped`, `fenced` or `failed`, sweep counts and
  the last refusal code. A `fenced` worker means another owner holds the
  database; do not force it.
- After a crash, wait for the owner TTL before starting a replacement.
- `reconcile` tasks require an operator reconciliation decision; the module has
  no automatic resolution for them.
- Back up the database file with SQLite's online backup, not a file copy, while
  WAL is active.
- The backup does not contain spooled refusals. Before sealing one, stop writers
  and empty the spool with `drain_refusal_spool`, or preserve a separate copy of
  it (C3d packet, section 5.0).

Missing for C3d: accepted security review, legacy-job disposition, accepted
rollback and runbook, Telos/Phylax contract review, and real adapters composed
outside `src/orama`. The operator performs the C3d review and accepts the exact
final SHA. A fresh interactive operator `gh auth login` is authentication evidence,
not an independent review or acceptance by itself.

## 12. Out of this slice

Network API and Telos-backed HTTPS surface; real Phylax/Telos adapters; common
header acceptance (IC-29); reconciliation tooling for `reconcile` tasks;
idempotency and audit retention clock; legacy-job disposition (IC-20); multi-host
qualification; any PT change.
