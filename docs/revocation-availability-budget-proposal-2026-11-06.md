# Revocation availability: ratified target and historical measurements (C6)

> **2026-11-06 operator update (CL-2/CL-3):** The workload/SLO specification
> is approved; target-filesystem measurement and qualification remain open.
> The proposal-era status and container evidence below are preserved history,
> not a claim of target-host availability. Detected absent or changing signing
> key trust now refuses the current operation, including prewarm and locked
> reuse/refresh; discarding a reuse memo alone is insufficient. Later requests
> may reverify, but a detected change is never hidden by an immediate retry.

**Status: target specification approved; physical target-filesystem qualification open.**
The operator directly confirmed the six J1 decisions on 2026-11-06, matching
GossipBus rows 6308/6309 under topic
`OPERATOR_RATIFICATION_ALL_SIX_DECISIONS_AND_CLOSURE_APPROVAL_20261106`.
The expected workload and budget below are approved targets, not a qualification
or an achieved availability claim. The measurements
below come from one container run ("container filesystem, not target host") and are
implementation evidence only. Serving stays dark; no deployment keys were used.

Register row: master closure plan C6, "Revocation availability — Oramasys": trust-and-byte-aware
snapshot validation; retirement/tamper/restart regressions; complete-send plus refresh benchmark
on target filesystem. Inputs: [capacity handoff](revocation-capacity-handoff-2026-11-03.md)
next gates 1 and 2, and remaining-work item 2 of the
[post-merge qualification record](release12-postmerge-qualification-2026-11-04.md).

## What changed in `scripts/revocation_feed_adapter.py`

The gap the handoff named was real at base `fe4049e`: every lookup re-ran the complete signature
and chain replay inside the cache's `BEGIN IMMEDIATE` write lock (about 0.6 s per lookup at 4096
events here), so concurrent lookups timed out at the 0.1 s lock wait. The base was already safe
(it re-verified everything every time); it was slow. The handoff's warning was that a naive
bytes-only cache would revive trust in a retired key.

- **Trust-and-byte-aware reuse.** A lookup skips the replay only when the cached signed state and
  feed match a per-instance record by SHA-256 *and* length, and every key identifier that signed
  them still resolves to the same trusted public key. Trust is sampled before and after the full
  verification; if it changed, nothing is recorded. Any byte, length, digest, or head change, and
  detected trust change (retirement, replacement, or resolver error) refuses the
  current operation. A later operation may perform a full replay; the current
  operation must not retry recovered trust into an allow.
- **No persistence.** The record lives in memory only. A restart or a failed refresh discards it,
  and a restarted instance still needs an explicit successful refresh before any lookup.
- **Per-lookup checks kept.** The clock high-water mark and the 60 s freshness window are still
  checked on every lookup. Empty, unknown, or unverifiable state raises `RevocationUnavailable`;
  it never means "not revoked".
- **Replays outside the write lock.** A lookup that finds a changed snapshot replays it in a plain
  read before taking the write lock. Concurrent lookups on one instance share that single replay.
  The locked path rechecks bytes, trust, clock, and freshness and makes the decision.
- **Refresh.** Refresh verifies its input once, before the write lock. Under the lock it resamples
  trust, refuses detected changes, and checks freshness at the locked time. For its
  antirollback comparison it reuses its own record of the previous snapshot.

Regressions in `src/tests/r3_interop/test_revocation_feed_adapter.py` (Phylax R3 lane):

- key retirement, replacement, and resolver failure after a snapshot write
- no revival of a retired-key snapshot after restart
- after a warm lookup: state and feed truncation, extension, byte flip, other-head state or feed,
  and a re-signed head-digest mismatch
- a cross-instance writer replacing the reused snapshot
- clock rollback and expiry with reuse
- restart and failed-refresh discard
- replays outside the lock
- trust retired between the outside-lock verification and the locked commit
- single-flight concurrent replay

## Benchmark harness

**2026-11-06 harness correction:** The measured feed now remains at the
configured event count, so a 256-event run does not exceed the ratified bound
after refresh. Refresh re-signs that fixed-size feed; new revocations during
the measurement window are not modelled. Snapshot-construction failures are
counted, and an unfinished refresher prevents a successful result. The older
container measurements below used the earlier append-on-refresh harness and
are historical, not measurements of this corrected harness. A small synthetic
CI smoke run proves only harness execution, never target-host C6 compliance.

`scripts/benchmark_revocation_availability.py` (not part of the pytest suite). Each send is a
complete `SealedInertDriver.send`:

1. envelope check
2. final boundary, with the real adapter over a real signed synthetic feed
3. transactional send start
4. inert simulation
5. receipt settlement

A background refresher re-signs the fixed-size feed at wall time on a fixed
cadence. Retryable `approval_verifier_unavailable` is
retried up to `--retries` times with a 50 ms pause, because it does not burn the attempt. The
harness reports p50, p95, p99, and maximum latency for successful sends, the first-try
unavailable rate, the final error rate, and refresh latency and failures.

```sh
PYTHONPATH="src:$PHYLAX_SOURCE/src" python scripts/benchmark_revocation_availability.py \
  --events 256 4096 --senders 8 --sends 300 --send-interval 0.2 \
  --refresh-interval 15 --refresher separate --label "<filesystem description>"
```

Before setup, the harness checks the process soft descriptor limit against
`3 * (senders * sends + 3) + 3 * (senders + 2) + 128`, accounting conservatively
for SQLite sidecars, concurrent cache connections and fixed headroom. Eight
senders with 300 sends each require 7,367 descriptors. Insufficient capacity
refuses before stores are created, with required/available counts. The harness
never changes limits. Platforms without POSIX `resource` report capacity as
`not_checked`; that is not qualification. Obtain an operator-approved process
limit or reduce the workload explicitly, never silently alter approved inputs.

Modelling limits:

- Each send owns its attempt-store file, so attempt-store contention between senders, and between
  senders and refresh ingestion, is not modelled.
- Senders are threads in one process.
- The fixtures reuse the suite's synthetic inert harness (fake issuer-port signatures, fixed send
  clock).
- The run measures whatever filesystem holds the system temporary directory.

## Ratified expected workload

| Dimension | Approved expected | Stress, no budget approved |
| --- | --- | --- |
| Feed size, complete from genesis | ≤ 256 events | 4096 (adapter default ceiling) |
| Refresh | every 15 s from a separate adapter instance or process | every 1 s; same-instance refresh |
| Concurrent senders | 8 | 1 and 8 |
| Send rate | 5 sends/s per sender, 40 sends/s aggregate | 50 sends/s per sender |
| Retry on retryable unavailability | ≤ 2 retries, 50 ms apart | same |

At a 15 s cadence against the producer's 60 s state-age ceiling, three consecutive refresh
failures are tolerated before sends become unavailable.

Refreshing through the serving instance is **not** proposed. A refresh marks that instance
unavailable until it completes, by design.

## Ratified latency and error budget (expected workload)

| Measure | Approved target budget |
| --- | --- |
| Complete-send latency, including retries | p95 ≤ 50 ms, p99 ≤ 250 ms |
| First-try retryable unavailability | ≤ 1 % of sends |
| Final error rate after retries | ≤ 0.1 % of sends, per hour of steady load |
| Terminal refusal caused by revocation unavailability | 0 |
| Fail-open: any send allowed on stale, unknown, tampered, or untrusted state | 0; any occurrence is a defect, not budget |
| Refresh latency | p95 ≤ 1 s; 0 failures at steady state |

**2026-11-07 operator amendment:** The p95 budget is now <=60 ms for both
scheduled latency and successful-call send latency, superseding the historical
50 ms target above. Scheduled p99 <=250 ms and all other budgets remain
unchanged. The three consecutive operator-run Mac passes and separate native
Windows qualification are still required; this amendment qualifies no run.

**2026-11-16 operator amendment (native Windows, provisional):** The scheduled p95
budget for native Windows is <=150 ms. Mac and POSIX keep <=60 ms. Successful-call
send p95 stays <=60 ms and scheduled p99 stays <=250 ms on every platform.
**Superseded for native Windows runs:** the 2026-12-15 amendment below and the
2026-12-16 operator reconfirmation in
[section 3 of the baseline replay](closure/c6-windows-baseline-replay.md) set a 150 ms
target / 200 ms inclusive ceiling for both scheduled and successful-send p95;
Mac/POSIX stays 60 ms. Evidence:
oramasys PR 100, Windows 11 26200, CPython 3.13.14, SQLite 3.53.1, NTFS, one host;
scheduled p50 / p95 / p99 ms were 73.8 / 139.2 / 162.8 (control A), 73.9 / 138.4 /
164.7, 73.6 / 139.1 / 168.5 and 73.2 / 136.3 / 166.7 (candidates 1-3). The worst
p95 leaves about 7% headroom. Decided by the operator on 2026-11-16. The value is
provisional until it is re-measured in the service-account context, and like the
2026-11-07 amendment it qualifies no run. The keyed values live in
`scripts/c6_latency_budget.py`, which checks a harness result and never reports
qualification.

One container run of 2400 sends with 0 errors bounds the true error rate at about 0.125 % (95 %
upper bound). Showing ≤ 0.1 % therefore needs a longer target-host run, for example one hour at
the proposed rate (about 144,000 sends).

## Measured: container filesystem, not target host

Environment: Linux container, 4 vCPU, ext4 virtual disk, Python 3.13.18, Phylax `main` 1d2f2bb
(includes producer a7211df). Adapter at `954e089`; "base" is the adapter at `fe4049e` run by the
same harness. Each cell is one run. These values describe this container only.

**Proposed workload:** 8 senders × 300 sends, 0.2 s pacing, separate refresher every 15 s.

| Events | Adapter | Send p50 / p95 / p99 / max (ms) | First-try unavailable | Final error | Refresh p50 / max (ms), failed |
| --- | --- | --- | --- | --- | --- |
| 256 | new | 5.98 / 13.19 / 37.32 / 107.46 | 0.00 % | 0.00 % (0/2400) | 81.6 / 90.6, 0 |
| 256 | base | 71.12 / 341.31 / 395.59 / 480.71 | 24.29 % | 3.63 % | 100.6 / 101.9, 4 lock timeouts |
| 4096 | new | 10.76 / 23.59 / 1028.05 / 1173.45 | 1.67 % | 0.46 % | 998.5 / 1539.4, 0 |
| 4096 | base | 877.06 / 980.63 / 1019.86 / 1028.37 | 98.42 % | 91.54 % | 1591.4 / 1591.4, 11 lock timeouts |

At 256 events the new adapter meets every proposed number in this one container run. At 4096
events it misses the p99 and final-error proposals. No budget is proposed for 4096.

**Stress:** 1 s refresh, 100 sends per sender, 0.02 s pacing, new adapter.

| Events | Senders | Refresher | Send p95 / p99 (ms) | First-try unavailable | Final error |
| --- | --- | --- | --- | --- | --- |
| 256 | 1 | separate | 5.46 / 123.87 | 0.00 % | 0.00 % |
| 256 | 1 | same | 4.80 / 105.55 | 2.00 % | 0.00 % |
| 256 | 8 | separate | 30.87 / 111.07 | 0.75 % | 0.00 % |
| 256 | 8 | same | 24.77 / 110.25 | 2.12 % | 0.88 % |
| 4096 | 1 | separate | 18.21 / 939.18 | 3.00 % | 1.00 % |
| 4096 | 1 | same | 10.55 / 110.84 | 14.00 % | 13.00 % |
| 4096 | 8 | separate | 184.61 / 811.11 | 7.63 % | 3.37 % |
| 4096 | 8 | same | 113.61 / 187.99 | 26.25 % | 21.75 % |

The base adapter under the same stress had a final error of 0–48 % at 256 events and 18–99 % at
4096 events.

**Lookup-only** (`scripts/benchmark_revocation_feed.py`, 64 lookups, new adapter):

| Events | Workers | Median / p95 (ms) | Unavailable |
| --- | --- | --- | --- |
| 256 | 1 | 1.96 / 2.63 | 0 |
| 256 | 8 | 31.05 / 46.10 | 0 |
| 4096 | 1 | 6.91 / 9.13 | 0 |
| 4096 | 8 | 20.41 / 115.39 | 6 |

The same benchmark on the base adapter in this container gave:

- 4096 events, 1 worker: 569.98 ms median.
- 4096 events, 8 workers: 62 of 64 unavailable.
- 256 events, 8 workers: 45 of 64 unavailable.

All lookup unavailability, and every send failure in the new-adapter runs, was a retryable
fail-closed `RevocationUnavailable`. The underlying causes were cache lock timeouts
(`OperationalError`). No run recorded a terminal refusal. The benchmark cannot detect
fail-open; the regression tests cover that.

## Remaining limits and owner-held items

- **Target filesystem (owner-held).** The deployment owner must select the host, OS, and
  filesystem, then run the harness there with the confirmed workload. The operator
  selected the Mac APFS data volume; native Windows remains separately pending.
  Run only after final fixed-head CI and operator C3d acceptance. They should run it for
  long enough to resolve the error budget and record the label. This run is not that evidence.
- **Operator confirmation (complete for specification only).** The workload and
  budget are ratified targets. This does not establish measured compliance;
  C6 availability remains unqualified until target-host receipts are accepted.
- **Large-feed refresh.** Refresh still holds the cache write lock during
  `SqliteAttemptStore.ingest_events`, which re-verifies every event (about 0.6 s of a ≈1–1.5 s
  refresh at 4096 events). The first lookup after a change still costs one full replay per
  instance. Incremental verification of an extended prefix was not attempted.
- **Per-lookup writes.** Each lookup commits two fully synchronous write transactions, the clock
  observation and the decision. Under contention these hit the 0.1 s lock wait. They are the
  remaining source of retryable unavailability at 256 events.
- **Key retirement.** A key that signed any retained event or the cached state cannot be retired
  without the complete-from-genesis feed becoming unverifiable. Refresh then refuses, which is
  fail-closed but unavailable, until a producer or operator procedure re-establishes a verifiable
  feed and cache. This follows from the design; only no-revival is tested.
- **Not modelled.** The benchmark does not model a shared attempt store or multiple processes.

## 2026-12-15 operator amendments for native Windows C6

For subsequent native Windows C6 assessments, including service-account runs,
scheduled p95 and successful-send p95 each have a **150 ms target** and a
**200 ms inclusive ceiling**. The Mac/POSIX p95 limits remain 60 ms and
scheduled p99 remains 250 ms. Earlier receipts retain the limits used on
their dates.

Use the [native Windows baseline replay and final limits](closure/c6-windows-baseline-replay.md)
to assess new evidence per cell.

[Operator decision record](https://github.com/diazMelgarejo/Perpetua-Tools/blob/6754e662dc4491cc9ab6ef3cc9e7889e8ceec5af/.agent/memory/semantic/DECISIONS.md#2026-12-15--c6-native-windows-successful-send-p95-budget-amendment)
