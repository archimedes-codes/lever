# Runbook — `sync_records` is growing, and the sweeper's tripwire fired

**Subject of this document: the `sync_records` table** — one sealed record per
Archimedes row, `payload bytea` against a 2,032-byte TOAST crossover, governed by
ADR 0006 (`docs/decisions/0006-settings-sync.md`, for the sealed-blob precedent)
and ADR 0007 (`docs/decisions/0007-total-sync-e2ee.md`, for this table's shape:
§1 `payload bytea`, §7 no index beyond the two primary keys,
§9 no `kind` column, §10 no `nonce` column). **The 2,032-byte crossover is
recorded in `internal/store/migrations/0007_total_sync.sql` §1**, which quotes it
as "2,032 raw bytes in `heaptoast.h` at 8 kB pages"; the two documents that carry
the same figure are `0007-total-sync-e2ee.md` §6 and `docs/api-v1.md`'s push-body
bound. Neither is its origin. The thing that reports on it is
`cmd/lever`'s storage sweeper (`cmd/lever/sweeper_storage.go`), its read is
`(*store.PG).SyncStorageStat` (`internal/store/store_sync_storage.go`), and the
harness that measured it is
`internal/store/store_sync_storage_harness_test.go`.

**This is the first document in `docs/` about disk.** `docs/deployment.md` is
TLS-only, `docs/key-inventory.md` is secrets-only, and the research report this
runbook follows up is `docs/research/total-sync-no-gc-reclaim.md`. Read that
report first if you want the argument; read this if you have a tripwire firing.

---

## What the sweeper's log line means, attribute by attribute

One INFO line per `LEVER_STORAGE_STAT_INTERVAL` (default **1 h**), subject
`"sync storage: sync_records"`, written by `sweepStorageStat`
(`cmd/lever/sweeper_storage.go`; the log call is its `logger.Info` statement).
**It is always
at Info, never Debug**, because a metric that is never sampled is the defect this
sweeper exists not to repeat. There is no `/metrics` endpoint and nothing
scrapes it: **the line *is* the metric.**

| Attribute | What it is | What it is NOT |
| --- | --- | --- |
| `heap_bytes` | `pg_relation_size(oid)` — the **main fork only**. On a measured 85,816-row × 2.4 kB corpus this was 74.4 MB against a 2.0 GB TOAST relation. | The table's size. It cannot see TOAST **by definition**, and on this table it is ~3.5% of where the bytes are. |
| `toast_bytes` | `pg_relation_size(reltoastrelid)` — the payload's own home, addressed by the catalog pointer rather than by a guessed name. | A count of dead payloads. It is the whole relation's size, live and dead together. |
| `total_bytes` | `pg_total_relation_size(oid)` — heap + TOAST + indexes. | A sum you can subtract from: it is measured independently, and the *difference* from `heap_bytes` is the useful part. |
| `live_est` | `pg_class.reltuples` — an ANALYZE-maintained **estimate**. | A row count. It is `-1` until the first ANALYZE, which is the state of a table nobody has analyzed — and `-1` is **not** a denominator, so on such a table `tripwire` reports `-1` rather than comparing anything. |
| `dead_tup` | `pg_stat_user_tables.n_dead_tup` — **heap tuples, not bytes, and it excludes TOAST by construction** (the view filters `schemaname !~ '^pg_toast'`, so the TOAST relation is never its own row). | The bloat. See the next section: there are **three** independent ways it reads ~0 on a badly bloated table. |
| `hot_upd_ratio` | `n_tup_hot_upd / n_tup_upd`, and **0 rather than undefined** when no update has been seen (a Go integer division by zero would panic and take the sweeper's goroutine down). Guarded in `hotUpdateRatio`, `cmd/lever/sweeper_storage.go`. | An input to `tripwire`. It is **diagnostic only** and does not feed it — a ratio beside a threshold reads as an input to it, so the code says so in as many words. |
| `autovacuum_age_s` | Seconds since `last_autovacuum`. **`-1` means it has never run**, and `-1` rather than `0` because `0` reads as "vacuumed moments ago", which on a table autovacuum has never touched is the opposite of the truth. | A vacuum schedule. It is an observation about one relation. |
| `autovacuum_count` | How many times autovacuum has run on this relation. | Anything about other tables: a cluster-wide autovacuum stall shows up here as *this* table's count staying flat. It is also NOT evidence that autovacuum is being suppressed — a table can have that parameter switched off deliberately, which is exactly what the measurement below did. |
| `tripwire` | **A NUMBER, not a bool.** `1` = `dead_tup` is above `50 + 0.2 × reltuples`, `0` = it is below, **`-1` = UNKNOWN**, because `pg_class.reltuples` is the sentinel `-1` until the first ANALYZE and there is then no denominator to compare against. | A community standard, and not a boolean. **See below — this is local policy.** `-1` is NOT "fine" and NOT "bad": it is "not computable", and the arithmetic behind the other two values was never run. |
| `tripwire_reason` | The derivation the `tripwire` number came from: `autovacuum_vacuum_threshold + scale_factor x reltuples` when one was available, and on the sentinel path `reltuples is -1: no ANALYZE has run, so there is no denominator`. | A second opinion. It is the same fact as `tripwire: -1` in words, printed because a reader of the log line has neither the source comment nor this runbook. |

### The tripwire is derived, and it is LOCAL POLICY

`tripwire` is autovacuum's **own** documented trigger — `autovacuum_vacuum_threshold`
(default **50**) plus `autovacuum_vacuum_scale_factor` (default **0.2**) times
`reltuples` — evaluated against the observed estimate rather than a number picked
by eye (`deadTupleTripwire`, `cmd/lever/sweeper_storage.go`; the constants are
`autovacuumVacuumScaleFactor` and `autovacuumVacuumThreshold` in the same file).
What `tripwire: 1` says is therefore **"autovacuum has not kept up"**, and not
"some vendor drew a line at 20%".

**`-1` IS THE THIRD VALUE AND IT IS NOT A VERDICT.** `pg_class.reltuples` is `-1`
until the first ANALYZE, which is the state of a table nobody has analyzed, and
with a `-1` denominator the expression above has no threshold to compare against.
An earlier revision of this runbook described `tripwire` as a bool, and a bool
printed beside that state silently evaluated `dead_tup > 49.8` — "dead tuples over
forty-nine" — on a table of ANY size. `deadTupleTripwire` now returns `int` and
reports `-1` for unknown; `tripwire_reason` names the sentinel in words on the same
line. **Read `-1` as "there is no denominator", never as "below the trigger".** It
is the same sentinel `autovacuum_age_s` uses for a `NULL` `last_autovacuum`, which
is what makes the pair readable: both fields answer "never measured".

**Say this to anyone who asks where the number came from: there is no bloat
threshold in the PostgreSQL documentation, none at all.** Published figures span
**10% to "above 100%"**, and they disagree because they use **different
denominators** — dead/live, dead/(live+dead), `(table_len − tuple_len)/table_len`,
free-space fraction — and three of those can differ by 2–3× on one table. A
threshold quoted without its denominator is meaningless, and nearly every
published figure omits it. The expression above is worth printing precisely
because the database already acts on it.

It **scales with table size by design**, and that is why an absolute dead-tuple
*percentage* is the wrong shape for this table: a 4,000-row table at 43% dead is
fine, and a 50M-row table at 4% is fine, and a percentage calls the first an
emergency while calling the second nothing at all.

### The three other lines it can write

- `"sync storage: not sweeping (no database is configured)"` — Info, no sizes. A
  configuration, not a fault.
- `"sync storage: stat failed"` with an `error` — **Error**, and it carries the
  store's text. A fault.
- `"sync storage: sync_records is absent (migration 0007 not applied)"` — Info,
  no sizes. A fact about the deployment: `to_regclass('sync_records')` found
  nothing, so 0007 has not been applied. The migration is named because that is
  what you have to do about it.

One probe is capped at **2 s** whatever `LEVER_STORAGE_STAT_INTERVAL` says
(`storageStatTimeout`, `cmd/lever/sweeper_storage.go`), because
`pg_relation_size` takes `ACCESS SHARE` and so **blocks behind any `ACCESS
EXCLUSIVE` holder** — a `VACUUM FULL`, a `REINDEX TABLE`, an `ALTER TABLE`.

---

## Why `n_dead_tup` alone is not the answer

Every monitoring guide recommends it, and on this table it is the wrong number.
**Three independent ways to read ~0 while the table is badly bloated:**

1. **The reset.** Immediately after a `VACUUM` it reads ~0 — *while the file is
   at its bloated steady-state size*. This is the documented goal of `VACUUM`,
   and it is the exact state a TOAST-heavy upserted table spends most of its life
   in. The harness measured this shape: after 686,528 in-place upserts and a
   `VACUUM`, the file was 2.1 GB and `dead_tup` read **4,092** — against 2.0 GB of
TOAST that the count cannot see at all.
2. **The lag.** The docs are explicit that it "is an eventually-consistent count
   updated by each `UPDATE`, `DELETE` and `INSERT` operation". A sweeper sampling
   once an hour reads a number that has not caught up with the writes since — and
   this harness saw the same lag in the ROW count, twice, at two different
   readings. On the harness's FIRST run the post-seed sample reported **80,500**
   live rows against 85,816 written, a gap the harness's 5% validity floor was set
   from; the run the measured-numbers section below records read **85,500** for the
   same corpus. Two runs, two lag readings, same shape.
3. **It counts tuples, not bytes — and it excludes TOAST**, which is where the
   bytes are. `pg_stat_user_tables` filters `schemaname !~ '^pg_toast'`, so the
   TOAST relation is never its own row there. A dead heap version is a ~60-byte
   tuple plus a TOAST pointer; a dead payload is a whole sealed record in ~2
   chunk rows. On the measured corpus the TOAST relation was **2.0 GB against a
   74.7 MB heap**, so a heap-only count is blind on the order of 27× before you
   account for tuple size at all.

### The reading you act on is the byte split, not the tuple count

`heap_bytes`
and `toast_bytes` beside each other is the cheap TOAST signal, and it is a catalog
read: no heap scan, no table lock, sub-millisecond.

---

## What to do when the tripwire fires

Numbered, imperative, each step with its reason. Do them in order. The same three
queries the research named are the on-demand pass `TestSyncStorageMeasurementQueries`
in `internal/store/store_sync_storage_harness_test.go`. It is **opt-in by its own
variable** and skips unless you name it, so the command has to carry it:

```bash
LEVER_STORAGE_MEASURE_URL='postgres://…' go test -tags integration -count=1 \
    -run TestSyncStorageMeasurementQueries -v ./internal/store/
```

It logs all of them without asserting on any of them, and it connects to the
database exactly as given — which for a deployment means `public` — so it reads
the DEPLOYMENT's own tables rather than creating a schema of its own.

**Two entry points, and this runbook uses both.** The on-demand pass you run above
is `TestSyncStorageMeasurementQueries`. The measured table in "The measured
numbers" section comes from a DIFFERENT test in the same file,
`TestSyncStorageHarnessMeasuresBloat`, which seeds its own corpus in a private
schema and prints the sizes before and after. They are separate on purpose: one
reads a deployment, the other owns the corpus it measures.

**A SKIP IS NOT A PASS.** Run the command without `LEVER_STORAGE_MEASURE_URL` set
and it reports SKIP, because no `make` target sets that variable and the pass is
deliberately not pointed at whatever `LEVER_DATABASE_URL` happens to hold. That
skip is the expected result in `make verify-integration` and it is NOT the answer
to this section — set the variable.

### 1. Confirm it with the three queries before you touch anything.

```sql
-- 1. Is there bloat, and is HOT happening at all?
SELECT n_live_tup, n_dead_tup, n_tup_upd, n_tup_hot_upd, n_tup_newpage_upd,
       last_autovacuum, autovacuum_count
  FROM pg_stat_user_tables WHERE relname = 'sync_records';

-- 2. THE NUMBER THAT MATTERS: physical vs live, TOAST SPLIT OUT.
SELECT pg_size_pretty(pg_relation_size(oid))            AS heap,
       pg_size_pretty(pg_relation_size(reltoastrelid))  AS toast,
       pg_size_pretty(pg_total_relation_size(oid))      AS total
  FROM pg_class WHERE relname = 'sync_records';

-- 3. Exact dead bytes — ON DEMAND ONLY, never on a timer.
SELECT * FROM pgstattuple('sync_records'::regclass);
```

**Query 3's failure is the expected result and you should not chase it.**
`pgstattuple` is a contrib extension, **no lever migration creates one**, and
`postgres:16-alpine` does not ship it — on a stock server it answers
`42883 function pgstattuple(unknown) does not exist`, or `42704` once the
argument is cast to `regclass`. The harness reports that as *extension absent*
and stays green, because the absence is itself evidence for why `pgstattuple`
cannot be the sweeper's metric. If you do have it installed, note that it
**always performs a full-table scan** and that it **does not walk TOAST**
(`calculate_toast_table_size` is reached only from the `pg_table_size` /
`pg_total_relation_size` path), so `pgstattuple('sync_records')` measures the
heap and misses the payload — name `reltoastrelid` explicitly to see the bytes
that matter.

### 2. Check `last_autovacuum`'s age against the configured interval.

If `autovacuum_age_s` is `-1`, autovacuum has **never** run on this relation —
which on a deployed table means something is suppressing it, and the things to
check are a per-table `autovacuum_enabled = off` storage parameter, a
`autovacuum = off` in the cluster configuration, or an autovacuum worker that is
running but stuck on another relation. If the age is large and
`autovacuum_count` is flat, the worker is not reaching this table and the
tripwire is telling you the truth. **Do not tune anything until you know which of
the two you are looking at**: "autovacuum is slow" and "autovacuum never runs"
have different fixes and only one of them is a scale factor.

### 3. Consider a plain `VACUUM`, and be told plainly what it will not do.

```sql
VACUUM sync_records;   -- SHARE UPDATE EXCLUSIVE: readers and writers keep going
```

**A plain `VACUUM` WILL NOT SHRINK THE FILE.** It converts dead tuples into free
space *inside the same file* and records it in the Free Space Map, so the next
insert reuses it. Only a rewrite returns bytes to the operating system, and even
plain `VACUUM`'s tail truncation has to win an `ACCESS EXCLUSIVE` lock conditionally
within 5 s and removes only contiguous empty pages at the very end. If your goal
is "the disk is full", a plain `VACUUM` does not achieve it; if your goal is "the
table stops growing without bound", it does. Note also that it resets
`n_dead_tup` to ~0 (way 1 above), so **read the sizes before you vacuum, not
after**. Note also that an explicit `VACUUM` cannot run inside a transaction, so
it has to be issued on its own connection rather than from inside a migration, a
batch script, or anything else that opens one.

### 4. Then decide whether the growth is a problem at all.

The corpus is bounded by **current state**, not by change rate: a re-push
overwrites the row and bumps its version rather than appending
(ADR 0007 §6, "Updates are in place with no history"). So a table that has grown
to a steady state above its live-data floor is the designed behaviour, and the
question is whether the floor is acceptable — not whether the file is bigger than
yesterday. **There is no per-user quota in this tree today**, and a byte quota is
not cheaply expressible: `sync_records` has no size column, and
`syncRecordsRemainSQL` is deliberately an `EXISTS` rather than a `COUNT` because
a `COUNT` would scan the rest of the user's corpus.

---

## The measured numbers, and what they say

From one run of `TestSyncStorageHarnessMeasuresBloat` in
`internal/store/store_sync_storage_harness_test.go` — the test and its constants
are in that file, but **the numbers below are that run's log output and not
constants in it**: re-running produces new numbers, and no figure here is
guaranteed to reproduce. PostgreSQL **16.16** on
`postgres:16-alpine`, one user's corpus at the design's measured row count
(`docs/research/total-sync-design.md:41-49`), **32** rewrite passes over 25% of
the corpus, then one `VACUUM`. **The corpus DEVIATES from the measured payload
distribution in two ways, both stated in the header comment of
`internal/store/store_sync_storage_harness_test.go`, under the heading **"THE TWO
DEVIATIONS FROM THE MEASURED CORPUS"**: the payloads are
incompressible (`crypto/rand`, because sealed AES-GCM output is what the design
measured TOAST compression failing on — "16 MB stored for 16 MB of input",
`total-sync-design.md:77-79`), and every payload is a fixed **2.4 kB**, above the
2,032-byte crossover, rather than drawn from the measured median of **1,479 B**
which is *below* the crossover and would give the corpus no TOAST relation at all
("86,000 × 1.5 KB gives a 134 MB heap, 139 MB total, **no TOAST**",
`total-sync-design.md:80-82`).

| | rows written | `heap_bytes` | `toast_bytes` | `total_bytes` |
| --- | ---: | ---: | ---: | ---: |
| after the seed, before the rewrites | 85,816 | 10,043,392 (9.6 MB) | 234,340,352 (223.5 MB) | 254,263,296 (242.5 MB) |
| after 686,528 in-place upserts + `VACUUM` | 85,816 | 78,045,184 (74.4 MB) | 2,109,014,016 (2.0 GB) | 2,234,195,968 (2.1 GB) |

`n_tup_upd` **686,528**, `n_tup_hot_upd` **105,479** (15.4%), `n_dead_tup`
**4,092**, `VACUUM` **43.9 s**, `last_autovacuum` never, `autovacuum_count` 0.

**Those last two readings are an artefact of the harness, not a finding about the
deployment.** The run issues
`ALTER TABLE sync_records SET (autovacuum_enabled = off)` as a table storage
parameter before it seeds, so that a table re-estimated and compacted underneath
the measurement cannot make the "before" describe a different table from the
"after"; `SET autovacuum = off` would not have done the job, because autovacuum is
a background worker that never sees a session GUC. So `autovacuum_count 0` and
`last_autovacuum never` here mean "the run switched autovacuum off for the
duration", and the harness resets the parameter in its cleanup. **Do NOT apply
this runbook's own step-2 diagnostic to this measurement**: on a deployed table
`autovacuum_count 0` does mean something is suppressing autovacuum and is worth
chasing, but on this table it means the measurement suppressed it on purpose.

**Decision rule** (`heap + toast` against the live payload bytes, 85,816 × 2,400
= 205,958,400 B = 196.4 MB): physical **2,187,059,200 B (2.0 GB)**, ratio
**10.619×**, excess **1,981,100,800 B (1.8 GB)** ⇒ **real bloat**. A plain `VACUUM` ran first and did
not return a byte: the file is 10.6× the live payload *after* it.

**Read the row count in that table with care, because the probe's own counters do
not agree with it.** The seed wrote 85,816 records; the post-seed sample reported
`n_live_tup = 85,500` and `live_est = -1`, and the post-vacuum sample reported
`n_live_tup = 85,816` and `live_est = 85,816`. That `85,500` is THIS run's
reading; the harness's first run read **80,500** for the same 85,816-row corpus,
which is the gap its 5% validity floor was set from. The statistics are
eventually-consistent, they lagged during the run, and `-1` is not a row count at
all — it is the sentinel for "never analyzed". **It is also the tripwire's third
state:** with `reltuples` at `-1` there is no denominator, so the sweeper reports
`tripwire: -1` and says why in `tripwire_reason` rather than comparing against
`50 + 0.2 × (-1)`. That is the same lag that makes `dead_tup` unusable (way 2
above), and it
is why the harness's denominator is the count it wrote rather than the count the
database reported.

**Two findings that the run corrected rather than confirmed:**

- **`n_tup_hot_upd` is NOT zero.** The design measured 0% HOT for narrow indexed
  rows in every configuration including `fillfactor=70`
  (`total-sync-design.md:83-84`), and an upsert on `PRIMARY KEY (user_id,
  record_id)` does fail HOT's *indexed-column* condition. But HOT has **two**
  conditions and the second is not structural: the new tuple version must fit on
  the **same page**. On a freshly written heap every page is full, so an update
  misses on page space and HOT is 0 *for the page-space reason rather than the
  indexed-column one*; as churn accumulates the reusable space grows and the rate
  rises with it. **The measured range is 6.9% to 15.6%, and no figure in it may be
  quoted without its corpus and its pass count** — 6.9% was 12 rewrite passes over
  25% of an **80,000-row** corpus (not the 85,816 one this section measured),
  15.0% and 15.4% were 32 passes over the full **85,816**, and 15.6% was a run at
  the harness's **20,000-row** floor. The canonical record is the doc comment on
  `logStorageHarnessHOTVerdict` in `internal/store/store_sync_storage_harness_test.go`,
  which deliberately does NOT restate the latest run's rate: each run recomputes
  the rate from its own `SyncStorageStat` and logs it, and the log line is the
  record. The 15.4% above is that run's figure at that run's corpus and pass
  count. **Do not tell an
  operator HOT can never happen on this table.** Tell them it is small, that it
  depends on free page space, and that `fillfactor` buys the page-space condition
  and nothing else.
- **`pgstattuple` is absent, as expected**, on a stock `postgres:16-alpine`. Both
  spellings of the missing-extension error were observed and both are treated as
  "extension absent". Which absence you are *told* about depends on how you spell
  the call: `'sync_records'::regclass` resolves the relation first and answers
  `42P01 relation does not exist` when 0007 has not been applied, while an `oid`
  argument answers `42883` about the function.

**What this measurement does NOT establish**, and a reader should not infer it:
the corpus's payloads are 2.4 kB and incompressible, so its **absolute** sizes
are not comparable with the design's 408 MB figure for 85,816 real rows (~4.9 kB
each); the **ratios** are. The corpus is one user's, where a deployment holds
4,387 users' — autovacuum's behaviour on a 4,387-tenant table is unmeasured here.
And the churn is synthetic: 32 uniform passes over a quarter of the corpus is not
a client's write pattern, and a real corpus's dead-tuple distribution would
differ.

---

## The tombstone cost, stated once and correctly

**A deleted record's row stays in the heap carrying ciphertext nobody will read
again, and a lever tombstone costs roughly a FULL SEALED RECORD — around 2.3 kB
(ADR 0007 §6, "Per-record values (~2.3 kB sealed)") — rather than tens of bytes,
because sealing overhead is per record.** A deletion therefore makes the corpus
permanently *larger*. It is not a GC problem; it is a "the tombstone is not
cheaper than the record" problem.

**No server-side mechanism can notice, and that is settled rather than open.**
`docs/api-v1.md:1604-1611`: deletion is "a tombstone INSIDE the encrypted payload,
and it is a CLIENT-SIDE convention … lever has no delete verb, no `deleted` column
and no `kind` column (0007 §9), so it neither knows about tombstones nor can act
on one. A delete lever could see would be a delete lever could run, and an
indexable client-visible marker would be a marker the operator could query over —
the exact leak E2EE exists to prevent." Every one of those absences is permanent:
`migrations.Down` returns `DownUnsupported`. A sweeper can act on **age, version
or row count** and on nothing else.

---

## What is deliberately NOT here, and why

| Not here | Why not |
| --- | --- |
| **A `VACUUM FULL` schedule** | It takes `ACCESS EXCLUSIVE` **for the whole run**, and it stalls every other table's vacuum while it does — it is "a single long-running transaction". A timer that runs it is a self-inflicted outage. The PostgreSQL documentation's own advice is to "strive to use standard `VACUUM` and avoid `VACUUM FULL`". |
| **`pg_repack`** | Not in `contrib/`, absent from the official `postgres` image, and absent from Alpine entirely — and lever's final image is `gcr.io/distroless/static-debian12:nonroot`, which has **no shell and no package manager**. It would have to run from the DB host or an ops container, and there is no Kubernetes here to give it a home. Its dominant risk is also not the swap but the copy transaction: two 2026 GitLab production incidents were a `pg_repack` copy held open ~70 minutes, pinning the database-wide `xmin` horizon and blocking autovacuum cluster-wide. PostgreSQL 19 has `REPACK` in core; 16, 17 and 18 do not. |
| **`pg_squeeze`** | It needs `shared_preload_libraries` and a **cluster restart**, which is a deployment change rather than an operational one, and it is not installable in `postgres:16-alpine` either. |
| **`pgstattuple` on a timer** | It **always performs a full-table scan**, and it **does not walk TOAST**, so on this table it measures the heap and misses the payload — the two things that matter most about it are the two things that disqualify it from a poll. Every source that addresses cadence says the same thing ("there is little sense in running them often"; "never on a polling loop"). `pgstattuple_approx` "does not work on indexes or TOAST tables" either. |
| **A `fillfactor` change on `sync_records`** | It buys HOT's *page-space* condition and cannot buy the *indexed-column* one, and the measured HOT rate on this table is already a page-space artifact. A lower `fillfactor` costs file size forever for a condition the schema does not need help with. **UNVERIFIED**: no `fillfactor` configuration was measured in this harness; the claim rests on the design's 0%-at-`fillfactor=70` figure (`total-sync-design.md:83-84`) and on this run's **15.4% at the default — 32 rewrite passes over the full 85,816-row corpus**, which is the corpus and pass count that figure was measured at and which no other run here shares. |
| **An autovacuum tuning recommendation** | Lowering `autovacuum_vacuum_scale_factor` on `sync_records` is retro-fittable (a storage parameter is not a schema change) and the research recommends it, but **the right value is a measurement question and this harness did not measure churn on a real deployment**. UNVERIFIED: no recommended value is asserted here. |
| **A per-user quota** | It is the only bound that respects E2EE, and it is not built. See step 4 above for why a *byte* quota in particular is not cheaply expressible. |

---

## What this runbook does not cover

- **Reclaiming bytes at all.** No mechanism here returns bytes to the operating
  system, and choosing one is a separate piece of work. It is not deferred by
  preference: `docs/research/total-sync-no-gc-reclaim.md`'s **Gaps §4** states a
  BLOCKING condition — "Half B — the reclaim strategy — is **blocked on Half A's
  numbers** and should not be planned until they exist. Planning B first means
  designing against a premise this report has just dismantled." Half A's numbers
  are the section above, so the condition is now satisfiable on paper; choosing
  Half B is still a card of its own and is still unbuilt.
- **Other tables.** Everything here is about `sync_records`. `user_settings` is
  one bounded row per user (256 KiB), the notification queue is drained by its
  own worker, and none of them has a TOAST-heavy payload column.
- **Corpus growth modelling.** The harness measured one user's corpus once. It
  says nothing about how fast a deployment's corpus grows, and it cannot: growth
  is a function of client behaviour, and the server does not read the payloads.
- **Anything about the client.** A device that stops honouring tombstones is a
  client bug, and no server-side mechanism can detect or repair it.
- **WAL, checkpoints, replication lag, and disk provisioning.** This document is
  about one table's dead tuples. The design measured a 1 GB WAL on the source
  corpus (`total-sync-design.md:44`) and this runbook has nothing to say about
  it.