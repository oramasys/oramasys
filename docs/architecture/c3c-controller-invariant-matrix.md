# C3c Controller invariant traceability matrix (IC-1 to IC-29)

> **Status:** audit plus closure receipts. The receipts cite controller commits on this PR branch and a draft Perpetua Core
> branch. No serving, governed-flag, Core pin or `ACTIVE-GENERATION.json` change. COVERED rows cite evidence at the
> candidate head and still need C3c review; review may return any row to GAP.
> **Receipts revisions:** dated runs under "Test run", which do not all cover the same code: 2026-12-22 (UTC; Batches 1, 2A, 2B
> and 3, the IC-19 worktree test (test-only, see IC-19), an early IC-25 contention test and integration fixes), 2026-12-23 (UTC;
> code at `a6d7672` and `c602f84`) and 2026-12-24 (UTC; native Windows).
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
| IC-1 to IC-29 (doc 68 section 3.3) | 25 | 4 | 29 |
| Doc 68 section 10.1 explicit bullets (8 ICs, subset of the above) | 7 | 1 | 8 |
| Doc 68 section 10 acceptance bullets (8, not numbered ICs) | 7 | 1 | 8 |

COVERED IC ids: 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 21, 23, 24, 25, 26, 27, 28, 29.
GAP IC ids: 1, 19, 20, 22.
Section 10.1 GAP IC ids: 22.

## Doc 68 structure (what the source actually says)

- Doc 68 defines **exactly 29 invariants, IC-1 to IC-29**, in **section 3.3** ("Crystallized invariants", families A to I). No IC is added or missing.
- **Section 10** is eight unnumbered acceptance bullets that name no IC ids. **Section 10.1** is eight bullets keyed to
  IC-2, IC-9, IC-12, IC-14, IC-17, IC-22, IC-28 and IC-29. Section 10 and 10.1 therefore do not themselves enumerate IC-1 to IC-29;
  the statements below are taken from section 3.3 and cross-referenced to the section 10.1 bullets.
- The envelope card (author/actor, `availability`, Tier U/C, `redaction.allowlist_digest`) belongs to doc 69 and Core's header validator.
  The controller slice implements the doc 68 section 4.2 claim request, not the card. IC-7, IC-8, IC-9, IC-23 and IC-29 are largely card
  invariants. They were GAP in the audit and are now COVERED by the draft Core validator branch plus the injected-header integration
  in this branch; the production Core pin is unchanged.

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
| IC-1 | Only the controller process mutates claim state; clients, gossip, analytics are read-only. | `store.py:ControllerStore` (sole SQL writer; `apply_admitted`, `declare_task`, `recover_expired`) | `test_conformance.py::test_ic1_only_the_store_and_migrations_write_sql`; `::test_ic27_no_other_application_module_uses_the_controller_store`; `::test_ic1_controller_store_is_private_mode_0600_in_0700_dir`; `::test_ic1_sole_writer_cross_principal_write_is_denied` | GAP | Commit `bf37ebd` adds a 0600 file / 0700 directory test and a cross-user denial test. The denial test needs passwordless sudo to drop to `nobody`: it skipped on the macOS receipt run and passed on the Ubuntu CI runners at `4e19eed` (CI `test` jobs, Python 3.11 and 3.12) after `4e19eed` moved it into a workspace other users can reach. Same-user process isolation and the installed service identity are not proven; they belong to C3d and the C6–C8 host runs. |
| IC-2 | Writing an `availability`/liveness observation never updates a heartbeat store or confers authority. | `envelope.py:ClaimRequest._parse` (unknown fields refused); no liveness store exists | `test_conformance.py::test_ic2_observations_leave_every_record_unchanged` (parametrized: availability active/inactive, heartbeat) | COVERED | Asserts a 400 and a before/after snapshot of tasks, leases, idempotency, outbox, maintenance_owner. The controller refuses the field rather than accepting it as a card write-time statement, so this proves "no mutation", not card acceptance semantics. |
| IC-3 | Absent, invalid, expired, revoked or insufficient capability rejects a mutation before any task is examined. | `service.py:ControllerService._check_capability`, `ports.py:DenyAllCapabilityVerifier` | `test_ports.py::test_missing_proof_is_401`; `::test_wrong_proof_is_401`; `::test_revoked_principal_is_401`; `::test_expired_capability_is_401_even_if_the_adapter_allowed`; `::test_insufficient_scope_is_403`; `::test_unusable_adapter_answers_fail_closed`; `::test_default_ports_deny_everything` | COVERED | Port exceptions, malformed decisions and missing expiry are also denials. |
| IC-4 | Phylax verifies a capability bound to operation, task scope, expiry and controller audience, before task lookup. | `service.py:ControllerService._check_capability` (re-checks operations, task_ids, audience, expiry) | `test_ports.py::test_ic4_capability_precedes_task_lookup`; `::test_insufficient_scope_is_403` (operation, task, audience variants) | COVERED | `test_ic4_*` spies on `apply_admitted` and asserts it is never reached for an unauthorized unknown-task request. |
| IC-5 | A replayed, reordered or forged gossip event cannot create, renew, complete, release or bypass a claim. | `outbox.py:OutboxPublisher`; `store.py:ControllerStore.mark_published` (touches only `outbox.published_at`) | `test_outbox.py::test_ic5_duplicate_and_reordered_marks_cannot_mutate_claims`; `::test_ic5_replayed_event_cannot_be_turned_into_a_mutation`; `::test_ic5_no_controller_entrypoint_ingests_events`; `::test_publish_does_not_touch_claim_authority` | COVERED | The ingest test is a signature scan for `OutboxEvent` parameters; the replay test submits forged bodies through `ControllerService.submit` and asserts they are refused with state unchanged. |
| IC-6 | A local topology probe cannot create a principal, capability, lease or queue-write right. | `ports.py:CapabilityQuery` (no transport/topology field); `service.py:ControllerService.submit` (transport necessary, not sufficient) | `test_ports.py::test_ic6_verified_transport_alone_never_authorizes`; `::test_ic6_capability_queries_carry_no_topology` | COVERED | The "may select a read-only workflow" clause has no controller surface and is not asserted. |
| IC-7 | Tier U carries no default; a missing universal field is a validation error. | Core `perpetua_core/agent_envelope.py:validate_claim_header`; controller `envelope.py:_REQUIRED` (claim panel) | Core `test_agent_envelope.py::test_every_declared_field_is_required_without_defaults`; `::test_strict_types_time_and_claim_profile`; controller `test_envelope.py::test_required_field_has_no_default` | COVERED | Core branch `feat/doc69-common-card-validator` at `a935a63` (validator `612b526`). Core suite 364 passed. The production Core pin is unchanged; the controller receives the validator by injection (IC-29). |
| IC-8 | Tier C fields are declared (None/empty under `extra="forbid"`), never omitted. | Core `agent_envelope.py:validate_claim_header`; controller `envelope.py:_ALLOWED` (claim panel) | Core `test_agent_envelope.py::test_every_declared_field_is_required_without_defaults`; `::test_unknown_fields_refuse_without_echoing_input`; controller `test_envelope.py::test_unknown_fields_are_forbidden` | COVERED | Core `a935a63`: Tier C fields must be declared, unknown fields are refused, and non-null claim-conditional payloads without defined semantics are rejected. |
| IC-9 | When `author.agent_id != actor.agent_id`, `lineage` is required; omitting it fails validation. | Core `agent_envelope.py:_validate_lineage`; controller lineage persistence | Core `test_agent_envelope.py::test_lineage_requires_different_faces_and_explicit_panels`; controller `test_conformance.py::test_lineage_is_persisted_when_present_and_never_inferred` | COVERED | Core `a935a63` requires a complete lineage panel when author and actor differ. The controller persists supplied lineage and never infers it. |
| IC-10 | The actor never inherits the author's authority; reporting is not a claim; unknown author stays `unknown`. | Core `agent_envelope.py` (no credit or authority transfer); controller `service.py:ControllerService._check_capability` | Core `test_agent_envelope.py::test_ic10_unknown_author_stays_unknown_and_preserves_both_faces`; `::test_ic10_author_credit_and_identity_never_transfer_to_actor`; `::test_ic10_verified_actor_identity_is_metadata_not_authority`; controller `test_ports.py::test_ic10_successor_needs_its_own_capability` | COVERED | Core `f433370` adds the author-credit and unknown-author tests; each was checked by temporarily introducing the bad behavior. Controller capability stays per principal. |
| IC-11 | Exactly one transaction decides a claim; a loser gets a conflict, never an ambiguous success. | `store.py:ControllerStore._claim` (compare-and-set on `tasks` plus lease insert in `BEGIN IMMEDIATE`) | `test_conformance.py::test_ten_worker_race_one_controller`; `::test_ten_worker_race_separate_connections`; `::test_ten_worker_race_isolated_processes`; `test_store.py::test_second_claim_conflicts_and_changes_nothing`; `::test_claim_creates_one_lease_and_commits_outbox_and_audit`; `::test_failure_inside_the_transaction_commits_nothing` | COVERED | Race tests assert one `claimed`, one active lease, losers within `{already_claimed, version_conflict, busy}`. |
| IC-12 | Claim-scope idempotency is `principal+operation+key+digest`; workflow-scope idempotency is the application's; no shared key or table. | `store.py:ControllerStore.apply_admitted` (idempotency lookup); `envelope.py:ClaimRequest.request_digest` | `test_conformance.py::test_ic12_claim_key_after_workflow_rerun_stays_in_claim_scope` (section 10.1); `test_store.py::test_ic12_claim_scope_is_principal_operation_and_key` | COVERED | Workflow-scope absence is shown by table-name inspection (no table containing `workflow`; table set unchanged by a rerun). |
| IC-13 | Identical repeat returns the original result; same key with a different digest is refused. | `store.py:ControllerStore.apply_admitted`; `ClaimReceipt.from_json` | `test_store.py::test_identical_replay_returns_the_original_receipt`; `::test_same_key_with_different_content_is_rejected`; `::test_claim_replay_token_is_delivered_only_once_after_original`; `test_envelope.py::test_digest_is_canonical_and_excludes_proof` | COVERED | Behavior tested. Doc 68 wording for the one-time token disclosure (PR #102) is in diazMelgarejo/orama-system#546 (`effcc141`), accepted by the contract owner on 2026-12-22. |
| IC-14 | A stale `expected_task_version` cannot mutate state; the caller is told it conflicts. | `store.py:ControllerStore._claim`, `_lease_operation` (`task.version_conflict`) | `test_store.py::test_stale_expected_version_is_409_and_state_unchanged` (section 10.1); `::test_stale_version_on_lease_operation_is_409` | COVERED | Asserts 409 and an all-table before/after snapshot. |
| IC-15 | A lease has an expiry and an unguessable token; renew/complete/release/fail require principal and active lease. | `store.py:ControllerStore._lease_operation` (principal, `hmac.compare_digest` token, state, fence, expiry); `_claim` (`secrets.token_urlsafe(32)`) | `test_store.py::test_wrong_token_and_wrong_principal_are_403`; `::test_lease_token_is_stored_only_as_a_digest`; `::test_late_worker_is_refused_once_the_lease_time_passed` (all four lease ops); `test_expiry.py::test_expiry_fences_the_old_holder_before_reassignment` | COVERED | Wrong token and wrong principal are exercised on `complete` only; the check is a single shared code path for all four lease operations. |
| IC-16 | After uncertain delivery or process failure the claim is retained until an expiry/recovery rule decides it; never reissued on client timeout. | `store.py:ControllerStore.recover_expired`, `_expire_one` (pure returns to pending, external held in `reconcile`) | `test_conformance.py::test_isolated_worker_timeout_after_dispatch_retries_by_replay`; `test_expiry.py::test_external_effects_are_held_for_reconciliation`; `::test_nothing_recovers_before_expiry`; `::test_recovery_skips_inconsistent_rows_instead_of_guessing` | COVERED | |
| IC-17 | Restart preserves pending outbox delivery and never reissues an unexpired lease. | `store.py:ControllerStore` (WAL, `synchronous=FULL`, durable rows); `outbox.py:OutboxPublisher.publish_pending` | `test_outbox.py::test_ic17_process_killed_mid_publish` (section 10.1, real subprocess `os._exit`); `::test_ic17_pending_outbox_survives_restart`; `test_conformance.py::test_ic17_restart_never_reissues_an_unexpired_lease`; `test_store.py::test_restart_preserves_state_and_never_reissues_an_unexpired_lease`; `::test_retry_allowance_survives_restart_and_response_loss`; `test_replay_process_death.py::test_retry_process_death_preserves_commit_boundary` | COVERED | Kill test asserts the row is delivered, a second principal gets `task.already_claimed`, one active lease, and `PRAGMA integrity_check` is ok. |
| IC-18 | `recover-expired` is controller-only on a documented clock rule; no client may declare a lease expired. | `store.py:ControllerStore.acquire_maintenance`, `recover_expired`, `_now` (high-water mark); `envelope.py:OPERATIONS` (no recover operation) | `test_expiry.py::test_a_sweep_without_ownership_is_refused`; `::test_one_owner_per_database`; `::test_crashed_owner_is_fenced_after_its_ttl`; `test_envelope.py::test_malformed_values_are_invalid` (operation `recover-expired` is 400); `test_store.py::test_backward_clock_step_cannot_revive_a_lease` | COVERED | |
| IC-19 | Every new job carries `source_ref` and `expected_base_sha`; a claimant proves the base in a fresh worktree before editing. | `store.py:ControllerStore.declare_task`, `apply_admitted` (`task.source_mismatch`, now `400`); `envelope.py:validate_source_ref`, `validate_base_sha` | `test_store.py::test_source_line_mismatch_is_refused` (claim, renew, complete, release, fail × wrong ref or base); `test_conformance.py::test_ic19_worker_proves_the_base_in_a_fresh_worktree_before_editing`; `::test_ic19_worker_refuses_to_edit_a_worktree_at_another_base`; `test_store.py::test_declare_validates_inputs` | GAP | Controller side only. `declare_task` requires both values and the controller refuses a submitted `source_ref` or `expected_base_sha` that differs from the declared one (`task.source_mismatch`, `400`, on claim, renew, complete, release and fail). The clause "a claimant proves the base in a fresh worktree before editing" has no claimant-side implementation under `src/`: `FreshWorktreeWorker` is a class in `test_conformance.py`, and the two `test_ic19_*` tests exercise that test-local class, so they show the check is expressible, not that any claimant performs it. The controller cannot observe a worker's checkout, and a `source_mismatch` failure report is claimant-supplied. Commits `573c23f`, `b8bd034` (status `409` to `400`; reverse `b8bd034` if `409` was intended) and `faffa77` (the test-local worker). Closes when a production claimant (worker runtime or application adapter) runs `git rev-parse HEAD` against `expected_base_sha` in a fresh worktree before its first edit and a test drives that production code, or when the owner records that this clause is outside the controller and removes it from the controller's scope. Owner: see the routes table. |
| IC-20 | Rows created before this protocol need an explicit migration or handoff disposition; never silently treated as compliant. | `migrations.py:apply_migrations` (refuses a populated schema-1 store at version 2) | `test_migrations.py::test_populated_v1_refuses_without_changing_rows` | GAP | Only a populated schema-1 controller store is refused, with no accepted disposition mechanism. Legacy v1 queue rows have no controller handling. The migration ledger records the disposition as held. Contract section 9 says Not in this slice. |
| IC-21 | Audit and outbox use a minimal allowlisted envelope; secrets, prompts and proof never leave the store. | `outbox.py:PAYLOAD_ALLOWLIST`, `build_redacted_payload`; `store.py:ControllerStore._record` | `test_outbox.py::test_ic21_payloads_are_allowlisted`; `::test_egress_scan_failure_aborts_the_transition`; `test_ports.py::test_ic25_denials_are_audited_without_proof_material` | COVERED | Asserts lease token, proof, principal and source ref are absent from payloads and that no proof bytes appear in any table or database file. |
| IC-22 | Envelopes, receipts, events and published documents carry opaque refs; never paths, hostnames, device ids or ports. | `envelope.py:contains_topology`, `validate_opaque_id`; `outbox.py:assert_egress_safe`; published-document scanner in `test_outbox.py` | `test_outbox.py::test_ic22_every_emitted_artifact_is_clean`; `::test_ic22_published_controller_docs_are_clean`; `::test_ic22_document_scan_positive_control`; `::test_ic22_document_scan_clean_control`; `::test_ic22_topology_in_identifiers_is_refused_at_intake` | GAP | Detected classes, covered and tested: absolute and home paths, drive letters, backslashes, IPv4 and IPv6 literals, host-and-port pairs, the loopback name and local-domain suffixes are refused at intake by `validate_opaque_id` and by the egress scan; the published-document scan covers `orchestrator-controller-*.md`, this matrix and the C3d packet. Commits `20380e0` and `afeaed9`. Qualified code symbols such as `module.py::name` are not read as IPv6; an all-hex pair joined by a double colon still is. Not covered: a bare hostname without a local suffix passes both checks. Running the code, `validate_opaque_id` and `assert_egress_safe` accept a bare single-label hostname (for example `db01`), and a task declared and claimed with that value as its `task_id` appears unchanged in the receipt, the outbox event and the audit row. The detector cannot tell such a label from an opaque id. Closes with either an input contract that makes hostname-shaped identifiers unrepresentable (identifiers issued by a controller-owned scheme, or a required opaque form with a test that a bare label is refused), or another control showing that emitted identifiers cannot be hostnames. The portable-memory scan is section 10 bullet 7. Owner: see the routes table. |
| IC-23 | A card carries its own integrity evidence (digest, `redaction.allowlist_digest`, frozen values, `extra="forbid"`). | Core `agent_envelope.py:compute_header_digest`, `validate_claim_header`; controller `outbox.py:OutboxEvent.from_row`, `ALLOWLIST_DIGEST` | Core `test_agent_envelope.py::test_tamper_detection_covers_every_header_panel`; `::test_validated_header_is_detached_recursive_immutable_and_canonical`; controller `test_outbox.py::test_tampered_payload_is_not_delivered` | COVERED | Core `a935a63` hashes every header panel, verifies `redaction.allowlist_digest` and returns a detached immutable mapping. Outbox rows keep their own digests. |
| IC-24 | Explicit outcomes: 400/401/403/409, duplicate identical returns the original, no generic success for an indeterminate outcome. | `refusals.py:REFUSAL_STATUS`, `ClaimRefused`; `store.py:ControllerStore._tx` (`controller.busy` 503) | `test_ports.py::test_ic24_status_classes`; `test_conformance.py::test_ic24_vocabulary_is_closed_and_has_no_success_code`; `test_store.py::test_busy_database_is_a_determinate_503` | COVERED | Vocabulary also contains 404 and 503, which doc 68 does not list; the closed set test pins them. Later identical replays omit the original lease token, as the accepted Doc 68 wording (orama-system#546) now states. |
| IC-25 | Unauthorized, revoked and expired principals fail closed and are audited without proof material. | `service.py:ControllerService.submit` (calls `store.record_refusal`); `store.py:ControllerStore.record_refusal`, `_spool_refusal`, `_drain_refusal_spool`, `_set_aside`, `drain_refusal_spool` | `test_ports.py::test_ic25_denials_are_audited_without_proof_material`; `::test_ic25_refusal_under_write_contention_is_spooled_then_audited`; `::test_ic25_spooled_refusal_is_audited_when_the_store_reopens`; `::test_ic25_replayed_spool_record_is_not_audited_twice`; `::test_ic25_refusal_that_cannot_be_spooled_is_a_determinate_busy`; `::test_ic25_malformed_spool_record_is_kept_and_does_not_block_writes`; `::test_ic25_malformed_spool_files_never_block_writes_or_reopen`; `::test_ic25_spool_from_another_store_is_never_imported`; `::test_ic25_spool_occurred_at_accepts_the_sqlite_integer_maximum`; `::test_ic25_recursion_error_while_decoding_a_spool_file_is_malformed`; `::test_ic25_one_transaction_reads_a_bounded_part_of_the_backlog`; `::test_ic25_claim_and_expiry_sweep_succeed_over_a_large_backlog`; `::test_ic25_bad_spool_files_do_not_starve_good_records`; `::test_ic25_temporarily_unreadable_record_stays_and_is_imported_later`; `::test_ic25_persistently_unreadable_records_do_not_starve_good_ones`; `::test_ic25_bad_file_that_cannot_be_moved_is_skipped_without_failing`; `::test_ic25_setting_aside_never_overwrites_an_earlier_file`; `::test_ic25_drain_method_empties_a_large_spool_and_reports_what_is_left`; `::test_ic25_drain_method_stops_at_its_round_bound`; `::test_ic25_drain_method_never_reports_an_unlistable_spool_as_empty`; `::test_ic25_records_outside_a_backup_are_imported_once_after_restore`; `::test_ic25_every_spooled_record_is_one_the_drain_accepts`; `::test_ic25_refusal_with_an_unusable_clock_is_busy_not_spooled`; `::test_ic25_no_directory_is_listed_while_the_write_lock_is_held`; `::test_ic25_a_held_write_lock_keeps_the_retry_order`; `::test_ic25_a_chosen_file_that_is_gone_is_passed_over`; `::test_ic25_drain_method_counts_a_leftover_temporary_file`; `::test_ic25_long_action_spooled_by_earlier_code_is_still_imported`; `::test_ic25_rolled_back_transaction_keeps_the_spooled_record`; `::test_ic25_failed_commit_keeps_the_spooled_record`; `::test_ic25_two_drainers_that_chose_the_same_file_audit_it_once`; `::test_ic25_record_over_the_read_limit_is_set_aside_unchanged`; `::test_ic25_unsafe_spool_is_refused_for_a_write`; `::test_ic25_records_in_an_unsafe_spool_wait_until_it_is_private`; `::test_ic25_unsafe_rejected_folder_is_not_used`; `::test_ic25_spool_folders_are_created_private`; `::test_ic25_linked_spool_folder_is_never_used`; `::test_ic25_full_spool_is_a_determinate_busy_until_it_is_drained`; `::test_ic25_spooled_record_gets_its_name_durably`; `::test_ic25_archiving_rejected_files_restores_room_in_a_full_spool`; `test_service.py::test_capability_expiry_elapsing_during_store_lock_is_refused_and_audited` | COVERED | Operator decision 2026-12-22: the audit row must survive a locked database. Commit `657af31`: a refusal that cannot get the write lock is spooled privately (0600 file, 0700 directory) and enters `audit` in a later write transaction, also after reopen; the unique event id prevents duplicates; each record names its store id, so a fresh store at the same path (C3d quarantine) never imports it, and the C3d packet moves the spool with the store. One transaction reads at most 32 spooled files; bad or foreign files move into the spool's `rejected` subfolder without overwrite; unreadable ones are retried; `drain_refusal_spool` empties a backlog before a backup and also counts temporary and other entries. Files are chosen before the write lock, and only records the drain accepts are spooled (an operation over 64 characters is `unknown`; otherwise `controller.busy`). The spool holds about 10,000 entries; an unspoolable record, or a new record that must be spooled while it is full, returns `controller.busy` instead of an unaudited refusal; a repeat of the shared unverified record that is already saved needs no room and gets its normal refusal. No proof reaches any table, spool file or database file. Commit `5809d01`: the spool must pass the store folder's owner, access and link checks before any record in it is written, read or moved, and `rejected` before a file is moved into it. While the spool is unsafe its records wait and a new spooled refusal returns `controller.busy`. An unsafe `rejected` folder does not hold up good records that are already spooled; a new spooled refusal returns `controller.busy`. `drain_refusal_spool` raises if either folder is unsafe. See "Known limits of the IC-25 spool". |
| IC-26 | The controller imports Core contracts only and consumes Telos/Phylax decisions; Agate cannot authorize. | package-wide import surface; `ports.py` (ports owned here, no Telos/Phylax import) | `test_conformance.py::test_ic26_imports_are_stdlib_and_this_package_only`; `::test_section10_package_loads_without_v1_or_satellite_runtimes`; `test_ic29.py::test_controller_package_does_not_import_core` | COVERED | The allowlist is stdlib, this package and `orama.graph.private_store`; Core's header validator is injected, not imported. Doc 68 wording for this boundary is in orama-system#546 (`effcc141`), accepted by the contract owner on 2026-12-22. |
| IC-27 | The application submits declared jobs and renders state; never reimplements claim semantics; no second job-state writer. | `application.py:ApplicationAdapter` (injected `ControllerService` and read-only task model); `service.py:ControllerService.submit` | `test_conformance.py::test_ic27_application_adapter_has_no_store_sqlite_or_write_path`; `::test_ic27_application_adapter_submits_through_service_and_renders_read_only`; `::test_ic27_application_adapter_accepts_a_parsed_request`; `::test_ic27_adapter_resubmits_a_parsed_request_that_carries_a_header`; `::test_ic27_adapter_forwards_an_explicit_header_to_the_service`; `::test_ic27_application_adapter_read_facade_has_no_write_path`; `::test_ic27_no_other_application_module_uses_the_controller_store` | COVERED | Commit `bf37ebd` adds the adapter. `06bf28a` keeps a validated header out of a resubmitted body (found only by running IC-29 over batch 3) and passes an explicit header through. The deployed service identity is IC-1. |
| IC-28 | Projected task, principal or round values must equal the canonical value exactly and reject before state or capability lookup. | `envelope.py:ClaimRequest.from_mapping` (`correlation_task_id`, `actor_principal_id`, `correlation_round_ref`); `ports.py:RoundResolver`; `service.py:ControllerService._check_round_projection` | `test_ports.py::test_ic28_projection_mismatch_precedes_capability` (task and principal); `::test_ic28_round_projection_*`; `::test_ic28_round_resolution_failure_fails_closed`; `::test_ic28_every_resolver_failure_is_round_resolution_failed`; `::test_ic28_unbounded_result_reads_only_what_proves_non_uniqueness`; `::test_ic28_round_lookup_waits_for_a_verified_transport`; `test_envelope.py::test_projection_mismatch_is_its_own_400` | COVERED | Commits `49be62b` and `bf37ebd`. `3c721ad` moves round resolution after transport verification so an unverified caller cannot probe round records; it still precedes capability and state lookup. Every failure raised by the `RoundResolver`, including a `ClaimRefused` that carries another stage's code, becomes `round.resolution_failed` (`400`) in the response and in the audit row (IC-25) from `5070b14`, so a resolver cannot emit a capability, transport or store code. A verified caller without a capability can still distinguish the four round codes (`round.resolver_absent`, `round.not_unique`, `round.resolution_failed`, `envelope.projection_mismatch`). Operator decision 2026-12-24: accepted. Such a caller may learn whether a round id it names resolves to exactly one record, and whether a resolver is installed and working; no record content is returned and no authority is granted. The resolver runs before the capability check as doc 68 IC-28 requires, so one uniform code would still not hide existence. |
| IC-29 | Adding the common header leaves every doc 68 section 4.2 claim field's semantics unchanged. | `envelope.py:HeaderValidator`, `from_mapping`, `_validate_header`; `service.py:ControllerService.submit`; `conftest.py` header hook; `test_ic29.py` | `test_envelope.py::test_header_without_validator_is_refused`; `::test_valid_header_with_stub_validator_is_accepted_and_semantics_unchanged`; `::test_invalid_header_refused_before_capability_or_state`; `::test_header_is_not_examined_for_an_unverified_transport`; `::test_malformed_body_is_reported_before_a_missing_header_validator`; `::test_digest_excludes_the_header`; `test_ic29.py::test_header_mode_submits_through_the_real_check_order`; `test_ic29.py::test_ic29_full_suite_with_valid_header`; `::test_header_hook_mode_is_consistent`; `::test_required_ic29_fails_instead_of_skipping_without_core`; `::test_worker_in_header_mode_carries_a_validated_header`; `::test_worker_that_skips_the_attach_fails_loudly_in_header_mode`; `test_envelope.py::test_header_snapshot_is_detached_and_recursively_immutable` | COVERED | Commit `75d7a53`. The header is optional, validated by an injected callable after transport verification (from `8167f4a`, so an unverified caller cannot drive the validator; header mode exercises that order only from `f7a6df6`, before which the harness attached headers while parsing), excluded from the digest and not persisted. With `C3C_CORE_SRC` naming Core `a935a63`, the earlier receipt runs passed with a Core-validated header on every in-process request; they do not cover subprocess workers, which parsed headerless requests in fresh interpreters (the ten-process race and the sole-writer controller in `test_conformance.py`, the killed-mid-publish script in `test_outbox.py`, and the retry child in `test_replay_process_death.py`). From the test commit `a6d7672` all four share the hook in `harness.py` and assert that their request carried a validated header. The attached evidence is a detached, recursively immutable snapshot (`30a3808`). Without Core on the path the runner skips; `C3C_REQUIRE_IC29=1` turns that skip into a failure. CI runs it in `.github/workflows/c3c-header-candidate.yml` against Core `efdc5b6`, the merge commit of perpetua-core#15; the production pin is unchanged. |

## Doc 68 section 10 acceptance bullets

These bullets carry no IC ids; they are mapped to the same tests.

| # | Criterion | Proving test(s) | Status | Notes |
| --- | --- | --- | --- | --- |
| 1 | Concurrent claims produce exactly one active lease. | `test_conformance.py::test_ten_worker_race_one_controller`, `::test_ten_worker_race_separate_connections`, `::test_ten_worker_race_isolated_processes` | COVERED | |
| 2 | Same idempotency request returns the original receipt; changed reuse is rejected. | `test_store.py::test_identical_replay_returns_the_original_receipt`, `::test_same_key_with_different_content_is_rejected` | COVERED | See IC-13 and IC-24 (Doc 68 wording accepted in orama-system#546). |
| 3 | A stale source line, lease, capability or expected version cannot mutate state. | `test_store.py::test_source_line_mismatch_is_refused` (all lease operations), `::test_wrong_token_and_wrong_principal_are_403`, `::test_stale_expected_version_is_409_and_state_unchanged`; `test_ports.py::test_revocation_mid_lease_blocks_completion`; `test_expiry.py::test_partitioned_worker_cannot_complete_after_fence` | COVERED | Source-line mismatch is tested on every lease operation (IC-19). |
| 4 | Restart preserves pending outbox and never reissues an unexpired lease. | `test_outbox.py::test_ic17_process_killed_mid_publish`, `test_conformance.py::test_ic17_restart_never_reissues_an_unexpired_lease` | COVERED | |
| 5 | Gossip replay cannot create, renew, complete or release a claim. | `test_outbox.py::test_ic5_replayed_event_cannot_be_turned_into_a_mutation` | COVERED | |
| 6 | Unauthorized, revoked and expired principals fail closed and are audited without proof material. | `test_ports.py::test_ic25_denials_are_audited_without_proof_material`, `test_service.py::test_capability_expiry_elapsing_during_store_lock_is_refused_and_audited` | COVERED | See IC-25 (`657af31`): the audit row survives write contention through the private spool, within the limits listed under "Known limits of the IC-25 spool". |
| 7 | Event egress is redacted and portable-memory/topology scans remain clean. | `test_outbox.py::test_ic21_payloads_are_allowlisted`, `::test_ic22_every_emitted_artifact_is_clean`, `::test_ic22_published_controller_docs_are_clean` | GAP | Redaction and the published-document topology scan are covered, except that a bare hostname without a local suffix is not detected (IC-22 is GAP). No portable-memory scan runs over the published artifacts; its forbidden fragments live in a local-only registry outside the repository. |
| 8 | The v2 controller can be tested without v1 runtime repositories present. | `test_conformance.py::test_section10_package_loads_without_v1_or_satellite_runtimes`, `::test_ic26_imports_are_stdlib_and_this_package_only` | COVERED | Asserts the relevant module names are absent from `sys.modules` after import. |

## Test run

Command, from a worktree of this repository at the base commit:
`PYTHONPATH=src <sibling-venv-python-3.11> -m pytest src/tests/orchestrator_controller -q -p no:cacheprovider`

Host: Windows 11, CPython 3.11, pytest 9.1.1 (a venv borrowed from a sibling checkout because the repository has no local venv on this host).

Result: **219 passed, 2 skipped, 0 failed** (about 8 seconds). The two skips:

- `test_migrations.py:42` skipped: POSIX mode bits (NTFS ACL privacy is covered by a separate Windows test).
- `test_store.py:121` skipped: IANA timezone data unavailable on this host.

Second run, macOS, CPython 3.13.18, SQLite 3.53.1, pytest 8.4.2, same command with a scratch
venv interpreter, on base revision `d620d1b0`, without this PR's controller changes: **221 passed, 0 skipped,
0 failed** (about 2 seconds). The counts differ from the Windows run by exactly the two Windows
skips: the POSIX mode-bits test runs here, and IANA timezone data is available here.

Every test named in the matrix that exists at `d620d1b0` passed in these two runs. Tests the matrix names that were added after `d620d1b0` did not run in them. Their receipts are in the dated runs below:

- The IC-1 mode and cross-user tests, the IC-19, IC-22, IC-26 and IC-27 tests and most IC-28 and IC-29 tests exist at
  `353b7b0`, the commit that recorded the 2026-12-22 run (the IC-1 cross-user denial test skipped there; see IC-1).
- The IC-28 tests `::test_ic28_every_resolver_failure_is_round_resolution_failed` and
  `::test_ic28_unbounded_result_reads_only_what_proves_non_uniqueness`, and the IC-29 tests
  `::test_header_snapshot_is_detached_and_recursively_immutable`, `::test_required_ic29_fails_instead_of_skipping_without_core`,
  `::test_worker_in_header_mode_carries_a_validated_header` and `::test_worker_that_skips_the_attach_fails_loudly_in_header_mode`,
  were added later. The first recorded run that contains them is the 2026-12-23 run at `a6d7672`.
- The IC-25 contention and spool tests are listed by receipt below. The 2026-12-22 run had only an earlier contention test,
  `::test_ic25_refusal_under_write_contention_keeps_its_code_and_no_proof` (`6ae54b7`), which the spool tests replaced.

| IC-25 tests in `test_ports.py` (`::test_ic25_` prefix omitted) | Added in | First recorded run that contains them |
| --- | --- | --- |
| `refusal_under_write_contention_is_spooled_then_audited`, `spooled_refusal_is_audited_when_the_store_reopens`, `replayed_spool_record_is_not_audited_twice`, `refusal_that_cannot_be_spooled_is_a_determinate_busy`, `malformed_spool_record_is_kept_and_does_not_block_writes` | `657af31` | 2026-12-23, `a6d7672` |
| `spool_from_another_store_is_never_imported` | `b3edd94` | 2026-12-23, `a6d7672` |
| `malformed_spool_files_never_block_writes_or_reopen`, `recursion_error_while_decoding_a_spool_file_is_malformed`, `spool_occurred_at_accepts_the_sqlite_integer_maximum` | `5070b14` | 2026-12-23, `a6d7672` |
| `one_transaction_reads_a_bounded_part_of_the_backlog`, `claim_and_expiry_sweep_succeed_over_a_large_backlog`, `bad_spool_files_do_not_starve_good_records`, `temporarily_unreadable_record_stays_and_is_imported_later`, `persistently_unreadable_records_do_not_starve_good_ones`, `bad_file_that_cannot_be_moved_is_skipped_without_failing`, `setting_aside_never_overwrites_an_earlier_file`, `drain_method_empties_a_large_spool_and_reports_what_is_left`, `drain_method_stops_at_its_round_bound`, `drain_method_never_reports_an_unlistable_spool_as_empty`, `records_outside_a_backup_are_imported_once_after_restore` | `755c8b1` | 2026-12-24, 342 passed, 8 skipped (recorded in `da46690`) |
| `every_spooled_record_is_one_the_drain_accepts`, `refusal_with_an_unusable_clock_is_busy_not_spooled`, `no_directory_is_listed_while_the_write_lock_is_held`, `a_held_write_lock_keeps_the_retry_order`, `a_chosen_file_that_is_gone_is_passed_over`, `drain_method_counts_a_leftover_temporary_file` | `86c8043` | 2026-12-24, 354 passed, 8 skipped (recorded in `f5019c8`) |
| `long_action_spooled_by_earlier_code_is_still_imported`, `rolled_back_transaction_keeps_the_spooled_record`, `failed_commit_keeps_the_spooled_record`, `two_drainers_that_chose_the_same_file_audit_it_once` | `a4ac758` | 2026-12-24, 358 passed, 8 skipped (recorded in `48b9b13`) |
| `record_over_the_read_limit_is_set_aside_unchanged` | `3662f98` | 2026-12-24, 361 passed, 8 skipped (recorded in `71e703d`) |
| `unsafe_spool_is_refused_for_a_write`, `records_in_an_unsafe_spool_wait_until_it_is_private`, `unsafe_rejected_folder_is_not_used`, `spool_folders_are_created_private`, `linked_spool_folder_is_never_used` | `5809d01` | 2026-12-24, 370 passed, 8 skipped, at `4325d61` |
| `spooled_record_gets_its_name_durably`, `full_spool_is_a_determinate_busy_until_it_is_drained` | `b487988`, `f1f3ab1` | 2026-12-24, 374 passed, 8 skipped, at `f1f3ab1` (native Windows, CPython 3.11) |
| `archiving_rejected_files_restores_room_in_a_full_spool` | `cd38888` | 2026-12-24, 375 passed, 8 skipped, at `cd38888` (native Windows, CPython 3.11) |

The receipts give summary counts with 0 failures, not a per-test list. The 342, 354 and 358 figures were later replaced in the
2026-12-24 section and are in this file's history. No IC-25 test is among the skips described for the 2026-12-23 run or among
the skips of repeat Windows runs of `da46690`, `f5019c8`, `48b9b13` and `71e703d`, which gave the same counts as recorded.

The Core tests (`test_agent_envelope.py`) belong to Perpetua Core and ran in its own run. These are Windows-host and macOS unit-test runs only; they are not real-host qualification evidence and
does not qualify any host, serving, SQLite-on-production-storage behavior or the C3d deployment gates.

### Receipts run (2026-12-22 UTC)

macOS, CPython 3.13.18, on the receipts commit of this branch:

- `PYTHONPATH=src python3 -m pytest src/tests/orchestrator_controller -q -p no:cacheprovider`:
  **271 passed, 2 skipped, 0 failed**. Skips: the IC-1 cross-user denial test (no passwordless
  sudo) and the IC-29 runner (Core not on the path).
- Same command with `C3C_CORE_SRC` naming a Perpetua Core checkout at `a935a63`:
  **272 passed, 1 skipped, 0 failed**. The IC-29 runner re-ran the whole controller suite with a
  Core-validated header on every in-process request and it passed. It did not cover four subprocess workers, which
  parsed headerless requests in fresh interpreters (see IC-29); worker coverage starts with the test commit `a6d7672`.
- Whole repository, `PYTHONPATH=src python3 -m pytest src/tests -q -p no:cacheprovider`:
  **3262 passed, 4 skipped, 0 failed**.
- Perpetua Core at `a935a63`, `PYTHONPATH=src python3 -m pytest -q`: **364 passed, 0 failed**.

Each batch also passed on its own before consolidation. Running them together found two
defects that no single batch showed, both fixed here: the merged C3d packet tripped the
document scan on `module.py::name` symbols (`afeaed9`), and the application adapter copied a
validated header into a resubmitted body (`06bf28a`). An automated security review of the
batch 3 commit led to `3c721ad` (transport before round resolution). This is a unit-test run
on one Mac; it is not host qualification evidence.

### Receipts run (2026-12-23 UTC)

Linux container, CPython 3.12 and 3.11, controller code and tests at `a6d7672`:

- `python -m pytest -q src/tests/orchestrator_controller`: **335 passed, 4 skipped, 0 failed** on both
  versions. Skips: the IC-1 cross-user denial test (the run was root) and three tests that need Core.
- `test_ic29.py` with `C3C_REQUIRE_IC29=1` and `C3C_CORE_SRC` naming Core `a935a63`: **14 passed, 0 skipped** on
  both versions. The nested header-mode suite includes the four subprocess workers.
- The IC-1 denial body, run once by hand as root with `nobody` as the competing writer: the open positive control
  was written and the private store was refused, in both modes. The pytest case itself still runs in CI only.
- Rest of the repository, `src/tests` without the controller suite: **2931 passed, 5 skipped, 0 failed** (3.12).
- At `c602f84` two of the skipped tests no longer need Core: the controller suite gives **337 passed, 2 skipped,
  0 failed** on both versions. The `production`, `core-r3` and `policy-r3` oracle cells met their result gate on 3.12,
  with the IC-1 cross-user test left out because the run was root.

### Receipts run (2026-12-24 UTC)

Native Windows, CPython 3.11, on this branch with the worker environment fix in `harness.py`:

- `python -m pytest -q src/tests/orchestrator_controller`: **361 passed, 8 skipped, 0 failed**.
- The same suite in header mode with Core `efdc5b6`: **361 passed, 8 skipped, 0 failed**.
- `test_ic29.py` with `C3C_REQUIRE_IC29=1` and Core `efdc5b6`: **12 passed, 2 skipped**.
- Before the fix, two subprocess worker tests failed here in header mode with either Core commit
  (`a935a63` or `2e8728b`), because the workers started without `SYSTEMROOT`.

These figures were recorded in `71e703d`; the section names no controller revision. A repeat run of `71e703d` (code as of
`3662f98`) on Windows, CPython 3.11, of the controller suite with `-rs` gave the same **361 passed, 8 skipped**. The names below
come from that repeat run. None is an IC-25 test.

| Skipped test | Reason |
| --- | --- |
| `test_conformance.py::test_ic1_controller_store_is_private_mode_0600_in_0700_dir` | needs POSIX file modes, `geteuid` and the `nobody` account |
| `test_conformance.py::test_ic1_nobody_workspace_is_traversable_by_other_users` | needs POSIX file modes, `geteuid` and the `nobody` account |
| `test_conformance.py::test_ic1_sole_writer_cross_principal_write_is_denied` | needs POSIX file modes, `geteuid` and the `nobody` account |
| `test_ic29.py::test_ic29_full_suite_with_valid_header` | Core validator unavailable |
| `test_ic29.py::test_nobody_prefix_skips_when_sudo_is_missing` | needs POSIX users |
| `test_ic29.py::test_nobody_prefix_probe_is_bounded_by_a_timeout` | needs POSIX users |
| `test_migrations.py::test_store_file_is_private` | POSIX mode bits; NTFS ACL privacy is covered by a separate Windows test |
| `test_store.py::test_admission_age_uses_elapsed_time_in_repeated_hour` | IANA timezone data unavailable on this host |

A later run the same day on native Windows, CPython 3.11, at `4325d61`: **370 passed, 8 skipped, 0 failed**, with the same eight
skips. The nine added cases are the five spool folder tests, two IC-28 resolver cases and two IC-22 path cases.

## Discrepancies and follow-ups

- The task framing (and this repository's invariants doc) point to "section 10 and 10.1"; the IC definitions are in doc 68 section 3.3 and sections 10/10.1 are acceptance lists (8 + 8 bullets).
- This audit and the repository's own mapping (`orchestrator-controller-claim-contract.md` section 9) now agree: IC-1 is partial and IC-20 is not in this slice.
- IC-13, IC-24 and IC-26: Doc 68 wording in orama-system#546 (`effcc141`) was accepted by the contract owner on 2026-12-22; the merge itself is the operator's.
- IC-19 and IC-22 were returned to GAP on review: IC-19 because the worktree proof exists only in a test-local worker class, IC-22 because a bare hostname without a local suffix passes intake and the egress scan and reaches receipts and events. Both rows keep their partial evidence.
- IC-25: operator decision 2026-12-22, the refusal audit row must survive a locked database; implemented in `657af31`. Its limits are listed below.
- IC-28: operator decision 2026-12-24, the distinct round refusal codes are accepted (see the IC-28 row).
- IC-19: `task.source_mismatch` moved from `409` to `400` (`b8bd034`). The operator confirmed `400` on 2026-12-24.
- IC-29 runs in CI through the `C3c header candidate` workflow, which checks out Core `efdc5b6`, the merge commit of perpetua-core#15, and sets `C3C_REQUIRE_IC29=1`; the production Core pin is unchanged.

## Known limits of the IC-25 spool

These limit the IC-25 guarantee. They do not change its status or the counts.

- **A full spool refuses, it does not discard.** From `f1f3ab1` the spool holds about 10,000 entries (`SPOOL_MAX_ENTRIES`), counting
  temporary files and everything in `rejected`, but not that folder itself. The controller writes at most 4 KiB per record, so its own records use about
  40 MB. At the limit a refusal that needs the spool returns `controller.busy`, the answer already given when a record
  cannot be spooled, and no audit record is deleted. Operator decision 2026-12-24: both the limit and this answer are
  confirmed. A drain makes room by importing good records, but it never empties `rejected`: if bad files accumulate there,
  room returns only when the operator archives or removes the reviewed files. The limit
  is per store and approximate: writers that check at the same moment can each go over it by one record. A `rejected` folder
  that is linked or not private is refused with `controller.busy`, not counted. It limits entries, not free
  disk space: a volume that is already nearly full can still fill up.
- **Power loss on Windows.** From `b487988` the final rename is `MoveFileExW` with write-through, so Windows is asked to finish it
  on disk before the refusal is returned. Microsoft promises a flush only for moves made by copying, not for a rename in
  one folder, so this is best effort. It has not been tested with a real power cut, and a drive that ignores flushes can
  still lose the name. A power loss before the rename leaves at most a temporary file for the operator to reconcile; that
  refusal had not been returned.
- **Unverified callers get one record.** Operator decision 2026-12-24: refusals before the transport is verified, malformed
  bodies included, share one audit record per store until an operator reviews it. The repeats are only counted, in memory
  and per store instance, so the count is lost on restart. Refusals after the transport check are still audited one by
  one and have no rate limit. A new shared record always goes through the spool, so if it cannot be saved there (a full or
  unsafe spool) the caller gets `controller.busy` and no record is kept. A repeat whose record is already in `audit` writes
  nothing and gets its normal refusal, also with a full or unsafe spool. While the record is still only in the spool, a repeat
  gets its normal refusal if the spool is full, and `controller.busy` if the spool is unsafe or its folder cannot be flushed. Processes that start at the same
  moment can each save one record: a saved file is never overwritten, the later process saves under
  `event-<id>.<random>.json`, and the import gives every record its own number and review. The same name keeps a record safe when a
  cleanup finds that another writer used a deleted name again. A review names the event id and the digest of the
  record that was shown, because a restored store can use an event id again. Saving without overwriting needs hard links on POSIX;
  a filesystem without them gives `controller.busy`. Tests: `test_ports.py::test_ic25_unverified_callers_get_one_audit_record_until_it_is_reviewed`,
  `::test_ic25_malformed_and_unverified_requests_share_the_one_record`,
  `::test_ic25_repeats_are_counted_for_the_record_they_repeat`,
  `::test_ic25_a_repeat_counts_only_when_the_saved_name_is_durable`,
  `::test_ic25_a_recovered_record_waits_for_a_review_after_a_restore`,
  `::test_ic25_recovered_records_wait_in_any_import_order`,
  `::test_ic25_a_review_that_imports_another_record_leaves_it_waiting`,
  `::test_ic25_a_different_record_with_a_used_event_id_gets_its_own_number`,
  `::test_ic25_a_conflict_without_a_free_number_stays_in_the_spool`,
  `::test_ic25_a_newer_spool_is_reviewed_once_after_a_real_restore`,
  `::test_ic25_a_review_counts_only_for_the_record_that_was_shown`,
  `::test_ic25_the_digest_covers_every_field_of_the_record`,
  `::test_ic25_a_review_of_a_renumbered_record_does_not_cover_its_look_alike`,
  `::test_ic25_cleanup_never_deletes_another_writers_record`,
  `::test_ic25_two_records_that_differ_only_in_their_number_are_both_kept`,
  `::test_ic25_a_look_alike_of_a_renumbered_record_is_kept`,
  `::test_ic25_a_spare_name_needs_no_longer_path_than_a_rejected_one`,
  `::test_ic25_nothing_waits_only_when_the_spool_holds_no_shared_record`,
  `::test_ic25_a_lookup_sees_a_record_that_another_process_moves`,
  `::test_ic25_a_rollback_leaves_a_conflicting_record_in_the_spool`,
  `::test_ic25_a_lookup_is_busy_while_a_shared_file_cannot_be_read`,
  `::test_ic25_a_valid_record_is_never_set_aside_for_a_damaged_one`,
  `::test_ic25_a_slow_spool_does_not_hold_up_another_store`,
  `::test_ic25_the_waiting_record_is_imported_ahead_of_a_backlog`,
  `::test_ic25_the_drain_reports_nothing_until_moved_files_are_durable`,
  `::test_ic25_a_late_copy_of_a_reviewed_record_does_not_reopen_it`,
  `::test_ic25_the_waiting_record_is_found_with_an_index`,
  `::test_ic25_a_record_imported_during_the_lookup_is_not_stepped_over`,
  `::test_ic25_a_new_spool_folder_is_durable_before_a_refusal_counts`,
  `::test_ic25_a_full_disk_keeps_the_refusal_in_the_spool`,
  `::test_ic25_a_verified_refusal_that_cannot_be_flushed_leaves_no_file`,
  `::test_ic25_a_refusal_after_close_is_saved_or_busy`,
  `::test_ic25_an_unusable_clock_refuses_busy_without_contention`,
  `::test_ic25_a_used_allowance_never_hides_a_verified_callers_refusal`,
  `::test_ic25_concurrent_unverified_callers_save_one_file_under_write_contention`,
  `::test_ic25_a_record_on_its_way_from_the_spool_to_audit_is_still_seen`,
  `::test_ic25_two_instances_in_one_process_save_one_file`,
  `::test_ic25_a_late_process_neither_replaces_nor_loses_a_record`,
  `::test_ic25_a_repeat_does_not_wait_for_a_busy_store`,
  `::test_ic25_the_waiting_record_is_never_imported_from_an_unsafe_spool`,
  `::test_ic25_a_review_without_a_record_imports_nothing`,
  `::test_ic25_a_damaged_shared_file_does_not_count_as_the_record`,
  `::test_ic25_a_backlog_does_not_delay_the_waiting_record` and
  `::test_ic25_an_unusable_spool_refuses_unverified_callers_without_a_write`.
- **An unsafe spool waits quietly.** Normal transactions succeed and skip it, so its records reach `audit` only after its owner and
  access are fixed. A direct `drain_refusal_spool` call reports the problem by raising `PermissionError`.

## Routes for open invariant evidence

| Invariants | Contract owner | Evidence required before closing the gap |
| --- | --- | --- |
| IC-1 | Oramasys controller, application composition and C6–C8 host owners | Run the cross-user denial test where it executes, then run through the installed service identity on the selected hosts. Same-user process isolation is a C3d decision. |
| IC-19 | Oramasys controller, application composition and C6–C8 host owners (the claimant implementation) | Production claimant code that runs `git rev-parse HEAD` against `expected_base_sha` in a fresh worktree before its first edit, driven by a test; or the owner's recorded decision that this clause is outside the controller. |
| IC-20 | C3d release owner and human operator | Record the reviewed disposition, pending legacy deliveries, and rollback result for each populated legacy store. [Disposition packet](https://github.com/oramasys/oramasys/pull/107) |
| IC-22 | Oramasys controller (envelope and identifier contract owner) | An input contract that makes hostname-shaped identifiers unrepresentable (controller-issued ids, or a required opaque form with a test refusing a bare label), or another control showing emitted identifiers cannot be hostnames. |
| Section 10 bullet 7 | Oramasys evidence publisher and upstream repository owners | Run the portable-memory check over the published artifacts and documents with the local-only registry, and retain the scanner inputs and results. |

The four GAP IC rows and section 10 bullet 7 stay open until the routed owner supplies the evidence or decision, and the
COVERED receipts still need C3c review. The section 10 and 10.1 acceptance bullets consume those
receipts during C3c and C3d review.
