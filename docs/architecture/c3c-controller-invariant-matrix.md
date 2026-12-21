# C3c Controller invariant traceability matrix (IC-1 to IC-29)

> **Status:** read-only audit, documentation only. No code, test, serving, governed-flag or pin change.
> **Base commit:** `d620d1b0f32275cafbf949c9d96a5650aef37240` (`origin/main` of this repository when audited).
> **Source spec:** `docs/v2/68-orchestrator-controller-satellite.md` in the `orama-system` repository, last changed at commit
> `6be0f2e9635ab57b79d44f4a83854e777233167d` (the file is byte-unchanged between that commit and `orama-system` `origin/main`
> `7cbfa67878430e8538f3be0998ac4ec55cd91c4a`). It is not vendored here; this repository's
> [`orchestrator-controller-invariants.md`](orchestrator-controller-invariants.md) links to it.
> **Audited code:** `src/orama/orchestrator_controller/` as merged by PR #95 (`8caeb8bf585620d2b5286fa976beff52e4989738`),
> PR #102 (`e82530b7824d2bf4d89f7a04b3201b1a1197e8fe`) and PR #104 (`4b34462674171a3af5cf910277d26b7a2262ee2b`), all ancestors of the base commit.
> **Tests:** `src/tests/orchestrator_controller/`.

## Counts

| Scope | COVERED | GAP | Total |
| --- | --- | --- | --- |
| IC-1 to IC-29 (doc 68 section 3.3) | 13 | 16 | 29 |
| Doc 68 section 10.1 explicit bullets (8 ICs, subset of the above) | 4 | 4 | 8 |
| Doc 68 section 10 acceptance bullets (8, not numbered ICs) | 5 | 3 | 8 |

COVERED IC ids: 2, 3, 4, 5, 6, 11, 12, 14, 15, 16, 17, 18, 21.
GAP IC ids: 1, 7, 8, 9, 10, 13, 19, 20, 22, 23, 24, 25, 26, 27, 28, 29.

## Doc 68 structure (what the source actually says)

- Doc 68 defines **exactly 29 invariants, IC-1 to IC-29**, in **section 3.3** ("Crystallized invariants", families A to I). No IC is added or missing.
- **Section 10** is eight unnumbered acceptance bullets that name no IC ids. **Section 10.1** is eight bullets keyed to
  IC-2, IC-9, IC-12, IC-14, IC-17, IC-22, IC-28 and IC-29. Section 10 and 10.1 therefore do not themselves enumerate IC-1 to IC-29;
  the statements below are taken from section 3.3 and cross-referenced to the section 10.1 bullets.
- The envelope card (author/actor, `availability`, Tier U/C, `redaction.allowlist_digest`) belongs to doc 69 and Core's header validator.
  The controller slice implements the doc 68 section 4.2 claim request, not the card. IC-7, IC-8, IC-9, IC-23 and IC-29 are largely card
  invariants; that is the main reason they are GAP here.

## Method

1. Read doc 68 section 3.3, section 10 and section 10.1 from the `orama-system` clone.
2. Read every controller module in full (`envelope`, `service`, `store`, `outbox`, `expiry`, `ports`, `refusals`, `migrations`) and
   assigned each invariant an owning `file:symbol`.
3. Opened each named test and read its assertions. **COVERED** means at least one named test asserts the clause(s) of the invariant that the
   controller owns (shared code paths exercised once are noted). **GAP** means the invariant, or a material clause of it, has no
   implementing code, or no test that asserts it, or is explicitly owned elsewhere and not yet built. Partial coverage is GAP.
4. The repository's own self-assessment (`orchestrator-controller-claim-contract.md` section 9) was used only as a cross-check; where this audit differs, the table says so.
5. Ran the controller test directory on Windows (see "Test run").

Test names are `file::test`, relative to `src/tests/orchestrator_controller/`. Module symbols are relative to `src/orama/orchestrator_controller/`.

## Matrix

| IC | Statement (one line) | Owner (file:symbol) | Proving test(s) | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| IC-1 | Only the controller process mutates claim state; clients, gossip, analytics are read-only. | `store.py:ControllerStore` (sole SQL writer; `apply_admitted`, `declare_task`, `recover_expired`) | `test_conformance.py::test_ic1_only_the_store_and_migrations_write_sql`; `test_conformance.py::test_ic27_no_other_application_module_uses_the_controller_store` | GAP | Both tests are static scans (SQL string literals inside the package; imports elsewhere in `src/orama`). Nothing asserts process-level exclusivity or that no other process or module writes the database file. Contract section 9 also calls this Partial and defers it to C3d. |
| IC-2 | Writing an `availability`/liveness observation never updates a heartbeat store or confers authority. | `envelope.py:ClaimRequest._parse` (unknown fields refused); no liveness store exists | `test_conformance.py::test_ic2_observations_leave_every_record_unchanged` (parametrized: availability active/inactive, heartbeat) | COVERED | Asserts a 400 and a before/after snapshot of tasks, leases, idempotency, outbox, maintenance_owner. The controller refuses the field rather than accepting it as a card write-time statement, so this proves "no mutation", not card acceptance semantics. |
| IC-3 | Absent, invalid, expired, revoked or insufficient capability rejects a mutation before any task is examined. | `service.py:ControllerService._check_capability`, `ports.py:DenyAllCapabilityVerifier` | `test_ports.py::test_missing_proof_is_401`; `::test_wrong_proof_is_401`; `::test_revoked_principal_is_401`; `::test_expired_capability_is_401_even_if_the_adapter_allowed`; `::test_insufficient_scope_is_403`; `::test_unusable_adapter_answers_fail_closed`; `::test_default_ports_deny_everything` | COVERED | Port exceptions, malformed decisions and missing expiry are also denials. |
| IC-4 | Phylax verifies a capability bound to operation, task scope, expiry and controller audience, before task lookup. | `service.py:ControllerService._check_capability` (re-checks operations, task_ids, audience, expiry) | `test_ports.py::test_ic4_capability_precedes_task_lookup`; `::test_insufficient_scope_is_403` (operation, task, audience variants) | COVERED | `test_ic4_*` spies on `apply_admitted` and asserts it is never reached for an unauthorized unknown-task request. |
| IC-5 | A replayed, reordered or forged gossip event cannot create, renew, complete, release or bypass a claim. | `outbox.py:OutboxPublisher`; `store.py:ControllerStore.mark_published` (touches only `outbox.published_at`) | `test_outbox.py::test_ic5_duplicate_and_reordered_marks_cannot_mutate_claims`; `::test_ic5_replayed_event_cannot_be_turned_into_a_mutation`; `::test_ic5_no_controller_entrypoint_ingests_events`; `::test_publish_does_not_touch_claim_authority` | COVERED | The ingest test is a signature scan for `OutboxEvent` parameters; the replay test submits forged bodies through `ControllerService.submit` and asserts they are refused with state unchanged. |
| IC-6 | A local topology probe cannot create a principal, capability, lease or queue-write right. | `ports.py:CapabilityQuery` (no transport/topology field); `service.py:ControllerService.submit` (transport necessary, not sufficient) | `test_ports.py::test_ic6_verified_transport_alone_never_authorizes`; `::test_ic6_capability_queries_carry_no_topology` | COVERED | The "may select a read-only workflow" clause has no controller surface and is not asserted. |
| IC-7 | Tier U carries no default; a missing universal field is a validation error. | `envelope.py:_REQUIRED`, `ClaimRequest._parse` (claim request only) | `test_envelope.py::test_required_field_has_no_default` (claim panel) | GAP | The card's Tier U fields are Core's header validator and are not implemented in this slice. Only the analogous claim-request required fields are tested. |
| IC-8 | Tier C fields are declared (None/empty under `extra="forbid"`), never omitted. | `envelope.py:_ALLOWED`, `ClaimRequest._parse` (unknown fields refused) | `test_envelope.py::test_unknown_fields_are_forbidden` (claim panel) | GAP | Unknown-field refusal is asserted. "Absence is a recorded decision" for Tier C has no implementation (card absent). |
| IC-9 | When `author.agent_id != actor.agent_id`, `lineage` is required; omitting it fails validation. | none (no author/actor fields in `ClaimRequest`; `lineage` is optional) | `test_conformance.py::test_lineage_is_persisted_when_present_and_never_inferred` (persistence only) | GAP | Section 10.1 bullet is not met: no test builds same-author and different-author cards or asserts omitted lineage fails. Owned by Core header validator. |
| IC-10 | The actor never inherits the author's authority; reporting is not a claim; unknown author stays `unknown`. | `service.py:ControllerService._check_capability` (capability is per principal, lineage unused for authorization) | `test_ports.py::test_ic10_successor_needs_its_own_capability` | GAP | Authority non-inheritance is asserted (successor with lineage naming the prior holder gets `capability.insufficient` until granted). "Credit stays on the author" and "unknown author stays unknown" have no code or test. Contract section 9 marks this Covered. |
| IC-11 | Exactly one transaction decides a claim; a loser gets a conflict, never an ambiguous success. | `store.py:ControllerStore._claim` (compare-and-set on `tasks` plus lease insert in `BEGIN IMMEDIATE`) | `test_conformance.py::test_ten_worker_race_one_controller`; `::test_ten_worker_race_separate_connections`; `::test_ten_worker_race_isolated_processes`; `test_store.py::test_second_claim_conflicts_and_changes_nothing`; `::test_claim_creates_one_lease_and_commits_outbox_and_audit`; `::test_failure_inside_the_transaction_commits_nothing` | COVERED | Race tests assert one `claimed`, one active lease, losers within `{already_claimed, version_conflict, busy}`. |
| IC-12 | Claim-scope idempotency is `principal+operation+key+digest`; workflow-scope idempotency is the application's; no shared key or table. | `store.py:ControllerStore.apply_admitted` (idempotency lookup); `envelope.py:ClaimRequest.request_digest` | `test_conformance.py::test_ic12_claim_key_after_workflow_rerun_stays_in_claim_scope` (section 10.1); `test_store.py::test_ic12_claim_scope_is_principal_operation_and_key` | COVERED | Workflow-scope absence is shown by table-name inspection (no table containing `workflow`; table set unchanged by a rerun). |
| IC-13 | Identical repeat returns the original result; same key with a different digest is refused. | `store.py:ControllerStore.apply_admitted`; `ClaimReceipt.from_json` | `test_store.py::test_identical_replay_returns_the_original_receipt`; `::test_same_key_with_different_content_is_rejected`; `::test_claim_replay_token_is_delivered_only_once_after_original`; `test_envelope.py::test_digest_is_canonical_and_excludes_proof` | GAP | Spec drift to reconcile: after PR #102 only the first retry receives the original `lease_token`; later replays return the receipt with `lease_token=None`. Doc 68 still says "returns the original result". Contract section 9 labels this Candidate. |
| IC-14 | A stale `expected_task_version` cannot mutate state; the caller is told it conflicts. | `store.py:ControllerStore._claim`, `_lease_operation` (`task.version_conflict`) | `test_store.py::test_stale_expected_version_is_409_and_state_unchanged` (section 10.1); `::test_stale_version_on_lease_operation_is_409` | COVERED | Asserts 409 and an all-table before/after snapshot. |
| IC-15 | A lease has an expiry and an unguessable token; renew/complete/release/fail require principal and active lease. | `store.py:ControllerStore._lease_operation` (principal, `hmac.compare_digest` token, state, fence, expiry); `_claim` (`secrets.token_urlsafe(32)`) | `test_store.py::test_wrong_token_and_wrong_principal_are_403`; `::test_lease_token_is_stored_only_as_a_digest`; `::test_late_worker_is_refused_once_the_lease_time_passed` (all four lease ops); `test_expiry.py::test_expiry_fences_the_old_holder_before_reassignment` | COVERED | Wrong token and wrong principal are exercised on `complete` only; the check is a single shared code path for all four lease operations. |
| IC-16 | After uncertain delivery or process failure the claim is retained until an expiry/recovery rule decides it; never reissued on client timeout. | `store.py:ControllerStore.recover_expired`, `_expire_one` (pure returns to pending, external held in `reconcile`) | `test_conformance.py::test_isolated_worker_timeout_after_dispatch_retries_by_replay`; `test_expiry.py::test_external_effects_are_held_for_reconciliation`; `::test_nothing_recovers_before_expiry`; `::test_recovery_skips_inconsistent_rows_instead_of_guessing` | COVERED | |
| IC-17 | Restart preserves pending outbox delivery and never reissues an unexpired lease. | `store.py:ControllerStore` (WAL, `synchronous=FULL`, durable rows); `outbox.py:OutboxPublisher.publish_pending` | `test_outbox.py::test_ic17_process_killed_mid_publish` (section 10.1, real subprocess `os._exit`); `::test_ic17_pending_outbox_survives_restart`; `test_conformance.py::test_ic17_restart_never_reissues_an_unexpired_lease`; `test_store.py::test_restart_preserves_state_and_never_reissues_an_unexpired_lease`; `::test_retry_allowance_survives_restart_and_response_loss`; `test_replay_process_death.py::test_retry_process_death_preserves_commit_boundary` | COVERED | Kill test asserts the row is delivered, a second principal gets `task.already_claimed`, one active lease, and `PRAGMA integrity_check` is ok. |
| IC-18 | `recover-expired` is controller-only on a documented clock rule; no client may declare a lease expired. | `store.py:ControllerStore.acquire_maintenance`, `recover_expired`, `_now` (high-water mark); `envelope.py:OPERATIONS` (no recover operation) | `test_expiry.py::test_a_sweep_without_ownership_is_refused`; `::test_one_owner_per_database`; `::test_crashed_owner_is_fenced_after_its_ttl`; `test_envelope.py::test_malformed_values_are_invalid` (operation `recover-expired` is 400); `test_store.py::test_backward_clock_step_cannot_revive_a_lease` | COVERED | |
| IC-19 | Every new job carries `source_ref` and `expected_base_sha`; a claimant proves the base in a fresh worktree before editing. | `store.py:ControllerStore.declare_task`, `apply_admitted` (`task.source_mismatch`); `envelope.py:validate_source_ref`, `validate_base_sha` | `test_store.py::test_source_line_mismatch_is_refused`; `::test_declare_validates_inputs`; `test_envelope.py::test_required_field_has_no_default` | GAP | Controller half is asserted, but the mismatch test uses `claim` only (shared path for the other operations is not exercised). The worker-side fresh-worktree proof has no code in this slice; `IsolatedWorker` in `test_conformance.py` is a test double that compares two strings. |
| IC-20 | Rows created before this protocol need an explicit migration or handoff disposition; never silently treated as compliant. | `migrations.py:apply_migrations` (refuses a populated schema-1 store at version 2) | `test_migrations.py::test_populated_v1_refuses_without_changing_rows` | GAP | Only a populated schema-1 controller store is refused, with no accepted disposition mechanism. Legacy v1 queue rows have no controller handling. The migration ledger records the disposition as held. Contract section 9 says Not in this slice. |
| IC-21 | Audit and outbox use a minimal allowlisted envelope; secrets, prompts and proof never leave the store. | `outbox.py:PAYLOAD_ALLOWLIST`, `build_redacted_payload`; `store.py:ControllerStore._record` | `test_outbox.py::test_ic21_payloads_are_allowlisted`; `::test_egress_scan_failure_aborts_the_transition`; `test_ports.py::test_ic25_denials_are_audited_without_proof_material` | COVERED | Asserts lease token, proof, principal and source ref are absent from payloads and that no proof bytes appear in any table or database file. |
| IC-22 | Envelopes, receipts, events and published documents carry opaque refs; never paths, hostnames, device ids or ports. | `envelope.py:contains_topology`, `validate_opaque_id`; `outbox.py:assert_egress_safe` | `test_outbox.py::test_ic22_every_emitted_artifact_is_clean` (section 10.1); `::test_ic22_topology_fragments_are_detected`; `::test_ic22_topology_in_identifiers_is_refused_at_intake`; `::test_ordinary_opaque_values_pass_the_scan` | GAP | Receipts, audit rows and outbox events from a full lifecycle are scanned, and topology-shaped ids are refused at intake. The section 10.1 bullet also requires scanning "published documents", which no test in this module does (contract section 9 treats it as repository hygiene). The scan is regex defense in depth: a bare hostname cannot be detected. |
| IC-23 | A card carries its own integrity evidence (digest, `redaction.allowlist_digest`, frozen values, `extra="forbid"`). | `outbox.py:OutboxEvent.from_row`, `ALLOWLIST_DIGEST`; `envelope.py:ClaimRequest` (frozen dataclass) | `test_outbox.py::test_tampered_payload_is_not_delivered` | GAP | Outbox rows carry payload and allowlist digests and tampering is refused. Card-level integrity evidence does not exist in this slice (the source module docstring itself says "IC-23, partial"). |
| IC-24 | Explicit outcomes: 400/401/403/409, duplicate identical returns the original, no generic success for an indeterminate outcome. | `refusals.py:REFUSAL_STATUS`, `ClaimRefused`; `store.py:ControllerStore._tx` (`controller.busy` 503) | `test_ports.py::test_ic24_status_classes`; `test_conformance.py::test_ic24_vocabulary_is_closed_and_has_no_success_code`; `test_store.py::test_busy_database_is_a_determinate_503` | GAP | Vocabulary also contains 404 and 503, which doc 68 does not list; the closed set test pins them. Later identical replays omit the original lease token (see IC-13). |
| IC-25 | Unauthorized, revoked and expired principals fail closed and are audited without proof material. | `service.py:ControllerService.submit` (calls `store.record_refusal`); `store.py:ControllerStore.record_refusal` | `test_ports.py::test_ic25_denials_are_audited_without_proof_material`; `test_service.py::test_capability_expiry_elapsing_during_store_lock_is_refused_and_audited`; `test_ports.py::test_refusal_messages_carry_only_the_code` | GAP | The expired-capability audit row is asserted in `test_service.py`. A busy database drops the audit row by design (documented in `record_refusal`); that edge is not tested. The service returns the refusal even when the audit write is dropped. |
| IC-26 | The controller imports Core contracts only and consumes Telos/Phylax decisions; Agate cannot authorize. | package-wide import surface; `ports.py` (ports owned here, no Telos/Phylax import) | `test_conformance.py::test_ic26_imports_are_stdlib_and_this_package_only`; `::test_section10_package_loads_without_v1_or_satellite_runtimes` | GAP | The module imports no Core at all; the allowlist is stdlib, this package and `orama.graph.private_store`. Doc 68 says "Core contracts only", so the one same-repo utility import is a documented deviation. |
| IC-27 | The application submits declared jobs and renders state; never reimplements claim semantics; no second job-state writer. | none (no application composition code exists yet) | `test_conformance.py::test_ic27_no_other_application_module_uses_the_controller_store` | GAP | Only asserts that no other `src/orama` module imports the controller. No test or code covers application submission/rendering, and a module could still write the database without importing it. |
| IC-28 | Projected task, principal or round values must equal the canonical value exactly and reject before state or capability lookup. | `envelope.py:ClaimRequest.from_mapping` (`correlation_task_id`, `actor_principal_id`); `service.py:ControllerService.submit` (parse precedes ports) | `test_envelope.py::test_projection_mismatch_is_its_own_400`; `test_ports.py::test_ic28_projection_mismatch_precedes_capability` | GAP | Task and principal projections are covered; the capability-first ordering test exercises `actor_principal_id` only, not `correlation_task_id`. Round projections and "round references must resolve to one record" do not exist in the controller. |
| IC-29 | Adding the common header leaves every doc 68 section 4.2 claim field's semantics unchanged. | none (`header` is an unknown field and refused) | `test_envelope.py::test_header_not_accepted_until_core_validator_exists` | GAP | The header is not accepted, so the section 10.1 bullet (add the header and assert the conformance suite still passes) cannot be run. |

## Doc 68 section 10 acceptance bullets

These bullets carry no IC ids; they are mapped to the same tests.

| # | Criterion | Proving test(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| 1 | Concurrent claims produce exactly one active lease. | `test_conformance.py::test_ten_worker_race_one_controller`, `::test_ten_worker_race_separate_connections`, `::test_ten_worker_race_isolated_processes` | COVERED | |
| 2 | Same idempotency request returns the original receipt; changed reuse is rejected. | `test_store.py::test_identical_replay_returns_the_original_receipt`, `::test_same_key_with_different_content_is_rejected` | GAP | See IC-13 and IC-24. The first identical retry can recover the token, and later replays omit it. |
| 3 | A stale source line, lease, capability or expected version cannot mutate state. | `test_store.py::test_source_line_mismatch_is_refused`, `::test_wrong_token_and_wrong_principal_are_403`, `::test_stale_expected_version_is_409_and_state_unchanged`; `test_ports.py::test_revocation_mid_lease_blocks_completion`; `test_expiry.py::test_partitioned_worker_cannot_complete_after_fence` | COVERED | Source-line mismatch is tested on `claim` only. |
| 4 | Restart preserves pending outbox and never reissues an unexpired lease. | `test_outbox.py::test_ic17_process_killed_mid_publish`, `test_conformance.py::test_ic17_restart_never_reissues_an_unexpired_lease` | COVERED | |
| 5 | Gossip replay cannot create, renew, complete or release a claim. | `test_outbox.py::test_ic5_replayed_event_cannot_be_turned_into_a_mutation` | COVERED | |
| 6 | Unauthorized, revoked and expired principals fail closed and are audited without proof material. | `test_ports.py::test_ic25_denials_are_audited_without_proof_material`, `test_service.py::test_capability_expiry_elapsing_during_store_lock_is_refused_and_audited` | GAP | See IC-25. The service still denies the request under contention, but the audit write can be dropped. |
| 7 | Event egress is redacted and portable-memory/topology scans remain clean. | `test_outbox.py::test_ic21_payloads_are_allowlisted`, `::test_ic22_every_emitted_artifact_is_clean` | GAP | Redaction is covered. No controller test runs a portable-memory or published-document topology scan. |
| 8 | The v2 controller can be tested without v1 runtime repositories present. | `test_conformance.py::test_section10_package_loads_without_v1_or_satellite_runtimes`, `::test_ic26_imports_are_stdlib_and_this_package_only` | COVERED | Asserts the relevant module names are absent from `sys.modules` after import. |

## Test run

Command, from a worktree of this repository at the base commit:
`PYTHONPATH=src <sibling-venv-python-3.11> -m pytest src/tests/orchestrator_controller -q -p no:cacheprovider`

Host: Windows 11, CPython 3.11, pytest 9.1.1 (a venv borrowed from a sibling checkout because the repository has no local venv on this host).

Result: **219 passed, 2 skipped, 0 failed** (about 8 seconds). The two skips:

- `test_migrations.py:42` skipped: POSIX mode bits (NTFS ACL privacy is covered by a separate Windows test).
- `test_store.py:121` skipped: IANA timezone data unavailable on this host.

Second run, macOS, CPython 3.13.18, SQLite 3.53.1, pytest 8.4.2, same command with a scratch
venv interpreter, on the `d620d1b0` tree (this PR changes docs only): **221 passed, 0 skipped,
0 failed** (about 2 seconds). The counts differ from the Windows run by exactly the two Windows
skips: the POSIX mode-bits test runs here, and IANA timezone data is available here.

Every test named in the matrix exists and passed in this run. This is a Windows-host unit-test run only; it is not real-host qualification evidence and
does not qualify any host, serving, SQLite-on-production-storage behavior or the C3d deployment gates.

## Discrepancies and follow-ups

- The task framing (and this repository's invariants doc) point to "section 10 and 10.1"; the IC definitions are in doc 68 section 3.3 and sections 10/10.1 are acceptance lists (8 + 8 bullets).
- Where this audit is stricter than the repository's own mapping (`orchestrator-controller-claim-contract.md` section 9): IC-10, IC-22, IC-24, IC-25, and IC-26 are marked Covered there and GAP here. Where it agrees on a gap: IC-1, IC-7, IC-8, IC-9, IC-19, IC-20, IC-23, IC-27, IC-28, IC-29.
- IC-13: doc 68 text should be reconciled with the one-time token disclosure introduced by PR #102.
- IC-26: doc 68 says "Core contracts only"; code allows one same-repository utility (`orama.graph.private_store`).
- Cheapest gap closers (not done here, docs-only task): a parametrized source-mismatch test over all lease operations (IC-19); a `correlation_task_id` capability-ordering test (IC-28); a published-document topology scan test (IC-22, section 10 bullet 7); Core header validator work for IC-7, IC-8, IC-9, IC-23, IC-29.

## Routes for open invariant evidence

| Invariants | Contract owner | Evidence required before closing the gap |
| --- | --- | --- |
| IC-1, IC-27 | Oramasys controller and application composition | Run through the actual application and service identity. Demonstrate that the active controller is the sole writer and that a competing process or application path cannot mutate the store. |
| IC-7, IC-8, IC-9, IC-23, IC-29 | Perpetua Core common-card validator and Oramasys integration | Exercise Tier U and Tier C presence rules, author/actor lineage, and card digest and redaction evidence. Run the controller suite with the validated header attached and verify existing claim field semantics. |
| IC-10 | Perpetua Core card identity and Oramasys authorization | Verify attribution to the original and unknown authors independently of the actor's own capability. Preserve the controller's capability-refusal evidence. |
| IC-19 | Oramasys controller and isolated-worker composition | Assert source mismatch on every lease operation and record the worker's expected base against the actual fresh worktree before editing. |
| IC-20 | C3d release owner and human operator | Record the reviewed disposition, pending legacy deliveries, and rollback result for each populated legacy store. [Disposition packet](https://github.com/oramasys/oramasys/pull/107) |
| IC-22 | Oramasys evidence publisher and upstream repository owners | Run topology and portable-memory checks over the published artifacts and documents, then retain the exact scanner inputs and results. |
| IC-13, IC-24 | Oramasys controller and Doc 68 contract owner | Reconcile Doc 68's original-result requirement with PR #102 and verify original, first-retry, and later-replay behavior against the accepted contract. |
| IC-25 | Oramasys controller store and Doc 68 contract owner | Specify the required audit behavior under contention and verify its durability, refusal outcome, and proof-material exclusion in a contention test. |
| IC-26 | Oramasys controller and Doc 68 contract owner | Reconcile the private-store dependency with the Core-only boundary. Verify the accepted import boundary and retain the test that loads without v1 and satellite runtimes. |
| IC-28 | Oramasys request and round owners, with Perpetua Core for shared values | Assert task projection refusal before capability/state access and prove that every round reference resolves uniquely with exactly the canonical value. |

The matrix continues to count all sixteen rows as gaps until the corresponding
evidence is reviewed. The section 10 and 10.1 acceptance bullets consume those
receipts during C3c and C3d review.
