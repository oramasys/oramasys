# C6 revocation cache queue: design

**Status: design approved by the operator on 2026-12-24.** The [C6 runbook](c6-qualification-runbook.md) requires review
of a measured design before lock ordering changes. The approval covers the design
in this note and its stated limits. It does not qualify a host, enable serving or
accept the 4,096-event results as within budget. This change qualifies nothing, and
earlier Windows receipts describe the code without it.

Two independent reviews of the first version (`759d59de`) said "accept with
changes". This text describes the corrected version. A later independent AI review by
reading accepted it with two advisory changes, both made since; it ran no tests or
benchmarks.

## Problem

Senders in one process share one revocation cache file. Two things made them slow:

- A sender that finds the file locked waits inside SQLite, which sleeps and polls.
  At the default Windows timer resolution those sleeps last much longer than
  requested, so the file sits free while senders are still asleep.
- A refresh could land between a lookup's preparation and its transaction. The
  lookup then verified the whole new snapshot while holding the write lock, about
  0.35 s for 4,096 events, and every other sender waited or was refused.

## Change

Adapter instances in one process that open the same cache file share one queue.

- A thread takes a turn for each write transaction and each snapshot read, and
  the next thread is woken when the turn ends. Wake order is not strictly
  guaranteed.
- While a refresh holds the turn, snapshot reads pass it, as SQLite already
  allowed. Without this, each lookup would wait out the limit during a refresh.
- The queue is found by the file's identity, so another letter case, an
  extended-length path or a hard link leads to the same queue. If the identity is
  unavailable, the resolved path is used. SQLite itself does not support a
  database opened through different hard links, and this does not change that.
- After a fork, the child starts with free queues. SQLite connections and the
  adapter's older locks are still unsafe to carry across a fork.
- No lookup verifies a snapshot while holding the write lock. If the snapshot
  changed after preparation, the lookup prepares once more, unlocked. If it
  changes again, the lookup is refused as unavailable and can be retried.
  The same single retry applies when a snapshot's state signature verified but it
  was outside its freshness window (normally: expired), its signing keys were all
  present and unchanged, and its bytes have since been replaced. Every other
  preparation failure refuses the lookup.
- `COMMIT` waits for readers only as long as `BEGIN` left of the same limit, and
  its own duration, including the disk write, is charged to the lookup. With
  nothing left it tries once. On failure the transaction rolls back and the turn
  is released. On `main`, `COMMIT` has a wait of its own.
- A write transaction keeps its changes in memory until `COMMIT` (page cache
  spill is off). Otherwise a large refresh could wait for readers in the middle
  of its writes, outside the limit. The feed size bound limits the memory.

## The 100 ms limit

- One lookup has one 100 ms allowance for waiting on locks: its snapshot read,
  its queue time, SQLite's waits at `BEGIN` and `COMMIT` and, if needed, its
  second attempt. A refusal at `COMMIT` can happen where `main` would have
  waited longer and succeeded.
- The allowance counts the elapsed time of those steps, not only the waiting:
  opening the connection, reading the row and the disk write at `COMMIT` use it
  up too. With a slow disk, a later step can have little or no wait left and be
  refused where `main`, with a separate wait per cache access, would succeed.
- It is not a hard ceiling. SQLite's busy handler sleeps in steps, and at the
  default Windows timer resolution each step can last longer than requested, so
  the wait that uses up the allowance can run well past it. Later steps of that
  lookup then try once without waiting.
- The limit does not cover signature checks, or waiting for another thread of the
  same instance to finish verifying the same snapshot. A lookup can take longer
  than 100 ms.
- A refresh has a separate limit for each of its cache accesses, as before;
  `BEGIN` and `COMMIT` of one transaction now share it.
- A timeout raises the same busy error as before, so a lookup still fails closed.

## Unchanged

- `BEGIN IMMEDIATE`, `synchronous=FULL`, the rollback journal and one durable
  clock transaction per attempt. A lookup that prepares twice records the time twice.
- The cache-then-store order in a refresh. A lookup holding the store lock can
  wait for the queue, but only within its limit, as it did for SQLite's lock.
- Separate processes. They are serialized by SQLite alone and still poll.

## Measurements

Native Windows, interactive user, Phylax `2c11d15`, 0.2 s send interval, separate
refresh instance every 2 s, two retries. "Refused first" counts sends whose first
try was unavailable. "Failed" counts sends that never succeeded.

These are short diagnostic runs, not budget evidence. Samples are small, and a run
with no failures does not show that failures cannot happen. Every completed
paired run is listed, for each version of the change.

Times are scheduled latency in milliseconds. The base is `main` at `302ccd8`.

### This version

Measured with the `COMMIT` change (shared wait with `BEGIN`, no page cache spill),
one run at a time.

| Events | Pair | `main` p95 / p99 | This PR p95 / p99 | Refused first, `main` / PR | Failed, `main` / PR | Refreshes ok (failed), `main` / PR |
| --- | --- | --- | --- | --- | --- | --- |
| 256 | 1 | 139.8 / 167.0 | 37.0 / 47.3 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 2 | 143.3 / 174.5 | 37.6 / 46.9 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 3 | 143.1 / 174.1 | 37.5 / 47.8 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 4,096 | 1 | 1010.3 / 1348.3 | 376.9 / 409.4 | 14 / 0 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 4,096 | 2 | 513.4 / 608.1 | 370.7 / 393.5 | 8 / 0 of 240 | 0 / 0 | 1 (1) / 2 (0) |
| 4,096 | 3 | 977.3 / 1287.2 | 373.9 / 396.4 | 17 / 0 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 256, one sender, no refresh | 1 | 7.5 / 7.8 | 10.0 / 10.3 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 2 | 10.0 / 10.3 | 9.9 / 10.3 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 3 | 9.9 / 10.2 | 10.1 / 11.6 | 0 / 0 of 40 | 0 / 0 | none |

At 4,096 events the send p95 was 634.5, 188.8, 624.9 on `main` and 375.6, 355.5, 372.7 on this PR.
In pair 2 `main` was faster by that measure; one of its two refreshes failed.

Refresh counts differ in every 4,096-event pair, so those rows did not face equal
refresh exposure. The harness stops refreshing when the senders finish, and the
faster run finishes sooner. The percentiles in those rows therefore do not isolate
the effect of the change.

### Before the `COMMIT` change, `163bff7`

| Events | Pair | `main` p95 / p99 | This PR p95 / p99 | Refused first, `main` / PR | Failed, `main` / PR | Refreshes ok (failed), `main` / PR |
| --- | --- | --- | --- | --- | --- | --- |
| 256 | 1 | 142.5 / 183.6 | 38.9 / 47.4 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 2 | 138.8 / 176.9 | 37.9 / 47.5 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 3 | 144.7 / 168.7 | 41.5 / 51.2 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 4,096 | 1 | 683.6 / 889.8 | 374.5 / 398.2 | 15 / 0 of 240 | 0 / 0 | 2 (0) / 2 (0) |
| 4,096 | 2 | 1152.6 / 1371.9 | 364.0 / 388.7 | 18 / 0 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 4,096 | 3 | 746.9 / 1000.1 | 386.9 / 409.2 | 6 / 0 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 4,096 | 4 | 781.4 / 1016.9 | 381.9 / 432.2 | 16 / 0 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 256, one sender, no refresh | 1 | 10.5 / 14.2 | 8.5 / 9.5 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 2 | 9.1 / 13.2 | 7.8 / 11.3 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 3 | 9.7 / 10.8 | 8.7 / 9.1 | 0 / 0 of 40 | 0 / 0 | none |

Pair 1 at 4,096 events overlapped other work on the same machine during its `main`
run, so pair 4 was added.

Refresh counts also differ in pairs 2 to 4 at 4,096 events.

### Earlier corrected version, not committed

This version gave each lookup one limit but could still verify a snapshot while
holding the lock. With the shorter wait, some sends failed for good at 4,096
events, which led to the second change above.

| Events | Pair | `main` p95 / p99 | This PR p95 / p99 | Refused first, `main` / PR | Failed, `main` / PR | Refreshes ok (failed), `main` / PR |
| --- | --- | --- | --- | --- | --- | --- |
| 256 | 1 | 145.9 / 184.2 | 38.0 / 47.9 | 1 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 2 | 135.8 / 158.5 | 38.6 / 50.4 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 3 | 132.9 / 171.7 | 44.8 / 55.4 | 2 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 4,096 | 1 | 1068.4 / 1594.2 | 366.3 / 389.3 | 11 / 0 of 240 | 1 / 0 | 2 (1) / 2 (0) |
| 4,096 | 2 | 1124.0 / 1388.5 | 367.1 / 427.5 | 16 / 7 of 240 | 0 / 6 | 2 (1) / 2 (0) |
| 4,096 | 3 | 1233.9 / 1767.1 | 421.9 / 430.6 | 15 / 18 of 240 | 0 / 10 | 3 (0) / 2 (0) |
| 256, one sender, no refresh | 1 | 8.4 / 10.1 | 9.0 / 33.5 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 2 | 9.0 / 9.8 | 8.9 / 13.2 | 0 / 0 of 40 | 0 / 0 | none |
| 256, one sender, no refresh | 3 | 7.1 / 8.3 | 7.2 / 8.9 | 0 / 0 of 40 | 0 / 0 | none |

### First version, `759d59de`

Measured by an independent reviewer, in isolated runs:

| Events | Pair | `main` p95 / p99 | This PR p95 / p99 | Refused first, `main` / PR | Failed, `main` / PR | Refreshes ok (failed), `main` / PR |
| --- | --- | --- | --- | --- | --- | --- |
| 256 | 1 | 135.8 / 162.3 | 38.8 / 50.5 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 2 | 157.3 / 185.4 | 38.6 / 49.9 | 2 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 256 | 3 | 147.0 / 167.8 | 39.5 / 50.1 | 0 / 0 of 480 | 0 / 0 | 5 (0) / 5 (0) |
| 4,096 | 1 | 1107.6 / 1307.0 | 366.7 / 506.6 | 17 / 5 of 240 | 0 / 0 | 3 (0) / 2 (0) |
| 4,096 | 2 | 601.9 / 714.6 | 371.2 / 499.7 | 10 / 5 of 240 | 0 / 0 | 1 (1) / 2 (0) |
| 4,096 | 3 | 614.5 / 718.9 | 428.2 / 574.0 | 12 / 2 of 240 | 0 / 0 | 2 (0) / 2 (0) |
| 256, one sender, no refresh | 1 | 9.5 / 20.3 | 7.9 / 10.6 | 0 / 0 of 40 | 0 / 0 | none |

The same reviewer excluded two preliminary runs that used the default temporary
folder: a 256-event `main` run (p95 144.4, p99 179.5, 1 of 480 refused first, 5
refreshes) and an interrupted run of this change that gave no result.

The author's own single runs:

| Events | Refresh | Code | p95 / p99 | Refused first |
| --- | --- | --- | --- | --- |
| 256 | none | This PR | 31.4 / 35.1 | 0 of 480 |
| 256 | every 2 s | `main` | 146.3 / 168.2 | 0 of 320 |
| 256 | every 2 s | This PR | 38.2 / 49.8 | 0 of 480 |
| 4,096 | every 2 s | `main` | 1026.2 / 1394.3 | 20 of 240 |
| 4,096 | every 2 s | This PR | 359.4 / 478.9 | 4 of 240 |

Short profiling runs used to find causes are not listed.

## Limits of this evidence

- 4,096 events is a stress shape. It still exceeds the C6 limits. The likely
  explanation is that senders wait for the new snapshot to be verified after each
  refresh, but these tables do not measure that wait, so it is not established.
- Some workloads could be slower than on `main`; none of these was measured:
  - many simultaneous snapshot reads, which the queue runs one at a time although
    SQLite could serve them together;
  - one uncontended sender, which pays for the queue without gaining from it (the
    runs are too small to measure that cost);
  - repeated snapshot changes, where a lookup prepares again and is refused after
    a second change, while `main` verifies under the write lock and answers.
- No Mac run, and no Windows service-account run, covers this code.

## Before it counts

1. A new native Windows service-account run on the merged tree.
2. A Mac run, because the shared adapter changes there too.
