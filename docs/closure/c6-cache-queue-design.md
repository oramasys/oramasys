# C6 revocation cache queue: design for review

**Status: proposed.** The [C6 runbook](c6-qualification-runbook.md) requires review
of a measured design before lock ordering changes. This change qualifies nothing,
and earlier Windows receipts describe the code without it.

## Problem

Senders in one process share one revocation cache file. A sender that finds the
file locked waits inside SQLite, which sleeps and polls. At the default Windows
timer resolution those sleeps last much longer than requested, so the file sits
free while senders are still asleep. The prewarm read also contends with the
write transactions of other senders.

## Change

Instances in one process that name the same cache file share one queue.

- A thread takes a turn for each write transaction and each snapshot read, and
  the next thread is woken when the turn ends. Wake order is not strictly
  guaranteed.
- No turn is held during a lookup's snapshot replay or signature preparation.
- While a refresh holds the turn, snapshot reads pass it, as SQLite already
  allowed. Without this, each lookup would wait out the limit during a refresh.

## Unchanged

- `BEGIN IMMEDIATE`, `synchronous=FULL`, the rollback journal and the one durable
  clock transaction per lookup.
- The 100 ms limit. Queue time is subtracted from SQLite's lock wait, and
  a timeout raises the same busy error, so a lookup still fails closed.
- The cache-then-store order in a refresh. A lookup holding the store lock can
  wait for the queue, but only up to that limit, as it did for SQLite's lock.
- Separate processes. They are serialized by SQLite alone and still poll.

## Measurements

Native Windows, interactive user, 8 senders, 0.2 s send interval, Phylax
`2c11d15`. Single short runs of 240 to 480 sends: diagnostic, not budget evidence.

| Events | Refresh | Code | Scheduled p95 | Scheduled p99 | First-try unavailable |
| --- | --- | --- | --- | --- | --- |
| 256 | none | This change | 31.39 ms | 35.08 ms | 0 of 480 |
| 256 | every 2 s | Base | 146.28 ms | 168.16 ms | 0 of 320 |
| 256 | every 2 s | This change | 38.20 ms | 49.80 ms | 0 of 480 |
| 4,096 | every 2 s | Base | 1,026.24 ms | 1,394.27 ms | 20 of 240 |
| 4,096 | every 2 s | This change | 359.43 ms | 478.94 ms | 4 of 240 |

No send ended in a final error. The 4,096-event shape still exceeds the C6
limits: a refresh holds the write lock while the attempt store ingests events.

## Before it counts

1. Review of this design.
2. A new native Windows service-account run on the merged tree.
3. A Mac run, because the shared adapter changes there too. It was not measured.
