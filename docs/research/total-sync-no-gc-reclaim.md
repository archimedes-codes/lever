---
status: current
last-verified: 2026-12-17
verified-by: five research angles (2026-12-17) — PostgreSQL 16 docs and REL_16/REL_17 source read directly, pg_repack source and issue tracker, four E2EE products' own bug trackers and specs, plus local audit of this tree. NO live Postgres measurement was possible: this machine has no psql, no postgres binary, no Docker daemon.
task: tsk_fa96b52b-d434-44b3-a4c9-c304fc8d37b7
---

# Total sync has no GC: the card's premise is a misreading of its own measurement, and the real defect is elsewhere

**This is a research report, not a plan.** It answers the card's three questions where the evidence
reaches, corrects the evidence that does not, and names what a later session must measure before it
can decide the reclaim strategy. The numbered HOW-IN-ORDER tasks belong to `specify`, in a session
started from this card.

**The settled question, in one sentence.** What reclaims the space a no-GC total-sync
`sync_records` table accumulates, whether the tombstone convention needs server-side help, and what
metric would tell an operator before it becomes urgent — given that the server holds ciphertext only,
`migrations.Down` refuses, the dependency count is settled at four, and the card's stated evidence
does not say what it is cited for.

## Executive summary

**The card's headline premise is wrong, and correcting it is the first deliverable.** `docs/api-v1.md:1633`,
`docs/decisions/0007-total-sync-e2ee.md:462` and `:519`, and `docs/research/total-sync-design.md:362`
and `:406` all state that "`VACUUM FULL` reclaims nothing (measured)". The measurement they cite says
the opposite: `VACUUM FULL` **returned the heap to exactly its starting size** (`total-sync-design.md:88`).
`VACUUM FULL` is the one operation in PostgreSQL that *always* compacts a table to its minimum size.
A rewrite that returns the table to its starting size **worked** — that starting size *is* the minimum
for a live set that never shrank. The measurement is evidence that the rewrite succeeded, and it has
been quoted four times as evidence that it failed.

**A real defect survives, but it is a different one, and it is worse than the card says.** Three facts,
each verified against a primary source:

1. **Plain `VACUUM` does not return bytes to the OS.** It converts dead tuples into free space *inside
   the same file* and records it in the Free Space Map. Only a rewrite shrinks the file, and even plain
   `VACUUM`'s tail-truncation must win an `ACCESS EXCLUSIVE` lock conditionally within 5 s and only
   removes contiguous empty pages at the very end (`vacuumlazy.c`, `lazy_truncate_heap`). The honest
   claim is "the file grows to a steady state above the live-data floor and nothing here measures or
   reclaims it" — not "nothing reclaims anything."
2. **The measurement looked at the wrong half of the table.** It says "the **heap**". `sync_records.payload`
   is `bytea` at ~2.3 kB sealed against a 2,032-byte TOAST crossover, so the payload lives in
   `pg_toast`. On this schema the dead bytes are roughly **40× more in the TOAST table than in the
   heap** — a dead heap version is a ~60-byte tuple plus a TOAST pointer; a dead payload is ~2.3 kB in
   ~2 chunk rows. A heap-only reading is structurally blind to where the growth is.
3. **The obvious metric is blind to it too, by definition.** `pg_stat_user_tables` excludes TOAST
   relations — verified from PostgreSQL 16's own `system_views.sql`:
   `WHERE schemaname NOT IN ('pg_catalog','information_schema') AND schemaname !~ '^pg_toast'`. So a
   bloat tripwire built on `n_dead_tup`, which is what every monitoring guide recommends, **measures the
   small part of this table and cannot see the large one.** This is the single most actionable finding
   in the report.

**On the card's two other questions, the tree already answers one and the world answers the other.**

- **(b) Does the tombstone convention need server-side help? No — and it cannot have any.** This is not
  open. `docs/api-v1.md:1606-1611` forbids the exact marker a sweeper would need: "A delete lever could
  see would be a delete lever could run … the exact leak E2EE exists to prevent." No `deleted` column,
  no `kind` column, and `migrations.Down` refuses, so every absence is permanent. Independently, **no
  E2EE product studied ships a server-side tombstone purge as a default** — Firefox's two proposals were
  WONTFIXed, and the plaintext `deleted` flag that would enable pruning is still unimplemented six years
  on. What ships is a *quota*.
- **(c) The trigger: there is no authoritative threshold, and the absence is the finding.** Published
  figures span 10% to "above 100%" and they are not even measuring the same denominator. The one
  defensible number is *derived* from a documented default (`autovacuum_vacuum_scale_factor = 0.2`) and
  must be labelled local policy, not community standard.

**Recommendation.** Rebuild the card on the framing that survives — *a tombstone costs a full-size row
forever, and nothing measures it* — and split it in two. The reclaim-strategy half cannot be answered
without a measurement that does not exist and cannot be taken on this machine; the metric half can be
scoped now, and its shape is settled: a **cheap-tier tripwire in `cmd/lever`** that watches
TOAST-inclusive size trend and stale `last_autovacuum`, with `pgstattuple` explicitly out of scope for
the sweeper and named as the on-demand follow-up.

## The card's rescope is also wrong, and the done-when numbers stand

The card was rescoped on 2026-12-15 on the premise that "if the 85,816 'messages' were mail rows, the
target corpus is gone." **They were not mail rows.** The figure is a table *inside the Archimedes state
database*, and the doc that produced it separates the two corpora explicitly:

| | rows / size | source |
| --- | --- | --- |
| `messages` (display transcripts) — **in `archimedes.db`** | 85,816 / 408 MB | `docs/research/total-sync-design.md:41-43`, under the heading "The Archimedes state, on one machine (`~/.local/share/archimedes/archimedes.db`, read-only)" |
| `mail.db` — a **different file** | 44 MB, 19 tables, FTS5 | `total-sync-design.md:222`, `:373` — verdict **`DEFERRED`**, "excluded by DECISION, not by oversight" |

`mail.db` was never in total sync's corpus; it was excluded before the measurement was taken. Archimedes
dropping email as a product feature therefore **does not touch this card's target corpus at all**, and
the done-when's "~4,400 sessions / ~86,000 messages" needs no change. The card's own warning
("Do not copy `#37`'s 44 MB figure into any bound") was correct and is moot: no bound was ever derived
from it. **Do not re-open the corpus question.** It is settled, and the rescope's central instruction
— "re-measure the corpus before measuring anything else" — is work that need not be done.

## Findings

### Q1. Is "`VACUUM FULL` reclaims nothing" true? No — it inverts the mechanism

`VACUUM FULL` *is* `CLUSTER`, and it rewrites the heap, rebuilds the indexes, **and rebuilds the TOAST
table by content-swap** (`cluster.c`: `swap_toast_by_content`; `vacuum.c` correspondingly skips the TOAST
recursion under `FULL` because "the toast table is automatically rebuilt by `cluster_rel`"). Its output
size is a function of the **live rows only**. So "the file came back to its starting size" can mean only
one thing: there was no excess in it to remove.

The docs say the goal is not even a minimum-sized table:

> "the idea is **not to keep tables at their minimum size**, but to maintain steady-state usage of disk
> space: each table occupies space equivalent to its minimum size plus however much space gets used up
> between vacuum runs." — PostgreSQL docs §24.1.2

Three further reasons the measurement cannot carry the weight placed on it:

- **"Exactly" is overclaimed.** A heap-only `VACUUM FULL` leaves freelist pages whose count depends on
  scan order; exact byte-equality across a run is not something it reliably produces, and index bloat is
  invisible to a heap-only reading on a table that is always indexed.
- **20 rewrites of 1,000 rows is a workload autovacuum keeps clean.** At the default trigger
  (`50 + 0.2 × 1000 = 250`), autovacuum fires dozens of times during that run. The experiment may have
  measured "a table autovacuum kept clean" — a success reported as a failure.
- **Nothing about it is reproducible.** There is no SQL, no `n_dead_tup`, no size function named, no row
  width, no payload size, no `fillfactor`, no TOAST setting, no run count, no harness, no test, no
  fixture and no script anywhere in the tree. `grep -rn "20 rewrites"` returns two prose hits;
  `grep -rn "pgstattuple\|pg_stat_"` returns **zero hits, whole tree**; there is no `scripts/` or
  `hack/` directory and zero `.sh` files. Against a repo that pin-cites `heaptoast.h` by constant name
  and Rust source by file:line, and whose ADR 0007 labels one figure "**AN ASSUMPTION, NOT A MEASUREMENT**"
  (`0007-total-sync-e2ee.md:286`), this is the least-provenanced measurement in the set — and it is the
  one the card rests on.

**What is still true, and is the card's real subject.** A re-push overwrites the row, so the *live* set
is bounded by current state — but that bound is **not a reclaim**. Dead tuples accumulate; plain
`VACUUM` makes that space reusable inside the file without returning it; only a rewrite returns bytes;
and nothing in the tree measures any of it. That is a real card. It is simply not the card the evidence
was quoted for.

### Q2. What actually reclaims the space

The mechanisms, ranked by what they cost and what they return:

| Mechanism | Returns bytes to the OS? | Lock | Fits this repo? |
| --- | --- | --- | --- |
| **Plain `VACUUM` / autovacuum** | **No** (except conditional tail truncation) | `SHARE UPDATE EXCLUSIVE` | **Yes — cheapest, and it is what the docs recommend.** "administrators should strive to use standard `VACUUM` and avoid `VACUUM FULL`" |
| `VACUUM FULL` / `CLUSTER` | Yes | `ACCESS EXCLUSIVE` for the whole run | Yes, but it stalls every other table's vacuum and is "a single long-running transaction" |
| `REINDEX` | Yes (indexes only) | `ACCESS EXCLUSIVE`; `CONCURRENTLY` takes only `SHARE UPDATE EXCLUSIVE` | Yes |
| `pg_repack` | Yes | 3× `ACCESS EXCLUSIVE` windows; retry loop | **No — see below** |
| `pg_squeeze` | Yes | Logical decoding | **No** — needs `shared_preload_libraries` + a cluster restart |
| Partition-and-drop | Yes (drop) | — | Not expressible: no partition key exists and `Down` refuses |
| **Per-user quota** | **No — it refuses writes rather than reclaiming** | none | **Yes, and it is the only bound that respects E2EE** |

**`pg_repack` is the wrong answer here, on four independent grounds.**

1. **It cannot run from this repo's deploy.** The final Docker stage is
   `gcr.io/distroless/static-debian12:nonroot` — no shell, no package manager, no `psql`. `pg_repack` is
   never in `contrib/`, is absent from the official `postgres` image, and absent from Alpine entirely. It
   would have to run from the DB host or an ops container, and there is no Kubernetes here to give it a
   home.
2. **PostgreSQL 19 has `REPACK` in core** (`sql-repack.html`; verified **absent** from 16, 17 and 18 —
   the page 404s on all three). Writing a runbook, a monitoring story and a cleanup procedure for an
   extension that the next major version supersedes is a real cost for a tree on 16.x.
3. **Its dominant risk is not the swap, it is the copy transaction.** Two GitLab production incidents
   (INC-13562 and INC-13766, 2026) were a `pg_repack` copy transaction held open ~70 minutes, pinning
   the database-wide `xmin` horizon and blocking autovacuum cluster-wide; INC-13766 was a public major
   incident. GitLab's own abort rule: cancel immediately if it blocks *any* regular query.
4. **Issue #8, "Strategy for busy tables", is 13 years old and still open** — on a write-heavy table the
   change log never drains. One 2024 report: a 1.5 TB table whose log reached 3 billion rows, abandoned.

`--jobs` is also worthless here: it parallelises *index* rebuilds only, and `sync_records` has one index
and is TOAST-dominated. **`fillfactor` is measurably counterproductive** — it buys HOT's page-space
condition, but an upsert on `PRIMARY KEY (user_id, record_id)` fails HOT's *indexed-column* condition
structurally, so `fillfactor=70` costs ~30% of file size forever for zero benefit. The tree already
measured 0% HOT at `fillfactor=70` (`total-sync-design.md:83-85`); that measurement is consistent with
the mechanism and is the one part of the original pass that was never in doubt.

**So the recommendation is autovacuum tuning plus a quota, not a rewrite schedule.** Lowering
`autovacuum_vacuum_scale_factor` on `sync_records` keeps the file near its steady state; a per-user quota
bounds the corpus without the server reading anything. Both are cheap. Both avoid the ACCESS EXCLUSIVE
window entirely. Neither returns bytes to the OS — and for a table bounded by current state, that is the
smaller half of the problem.

**On the quota's shape.** Matrix's one-time-key cap is the template worth copying, and its code comment
is the design rule: the limit is picked from a citable *client* invariant so the server "never rejects an
upload from a well-behaved client nor holds a key the client has already discarded." A count derived from
something the client already guarantees. `sync_record_versions` is the natural home — one row per user,
already written on every push. A **byte** quota is not cheaply expressible at all: `sync_records` has no
size column, and `syncRecordsRemainSQL` is deliberately an `EXISTS` rather than a `COUNT` "because a
COUNT would scan the rest of the user's corpus." And any client-driven reclamation pass is capped: the
manifest is bounded at `maxSyncManifestRows = 5000` (`internal/store/store_sync_manifest.go:104`), so a
corpus larger than that cannot be walked through the existing API.

### Q3. Does the tombstone convention need server-side help? No — and the tree has already settled it

This half of the card is **not an open question**. `docs/api-v1.md:1606-1611`:

> "**It is a convention on a payload-agnostic server, not a protocol feature**: lever has no delete verb,
> no `deleted` column and no `kind` column (0007 §9), so it neither knows about tombstones nor can act on
> one. A delete lever could see would be a delete lever could run, and an indexable client-visible marker
> would be a marker the operator could query over — **the exact leak E2EE exists to prevent.**"

`sync_records` is five columns and `migrations.Down` returns `DownUnsupported`, so every absence is
permanent. A sweeper therefore **cannot identify a tombstone** — it can only act on age, version or row
count. Any answer to (b) that involves the server recognising garbage contradicts a landed ADR and must
be recorded as a rejection.

The external evidence agrees, and it is one-directional. **No E2EE product studied ships a server-side
tombstone purge as a default:**

- **Firefox Sync** — the tombstone convention's origin. Two server-side designs were proposed and both
  WONTFIXed. Ryan Kelly: *"I'm leaning towards just leaving it as-is and eating the potential storage and
  traffic costs."* Richard Newman: *"there is no good solution possible."* When JR Conlin made it real —
  *"several users have acquired several GB of tombstones"* — the answer was **quota, not GC**: a 2 GB
  default counting bytes and record counts the server can measure without decrypting. The plaintext
  `deleted` flag that *would* permit pruning is still unimplemented six years on.
- **Matrix** — Synapse cannot delete a redacted event (the signed graph depends on it), so it keeps the
  row and reclaims only the body. **That is exactly a lever tombstone row.** Its mitigation was a cap,
  not a reclaim.
- **Nextcloud E2EE** — refuses the whole category in an explicit accepted-losses list, and treats an
  unverifiable server-side deletion as an **attack**: "the client MUST display a warning that the folder
  was maliciously deleted." Under this design a server that silently removes rows is indistinguishable
  from an adversary.
- **Atuin** — lever's shape in pure form, admitting it: *"We don't have anything for trimming the record
  store. Running deletions will always increase the size of records."*
- **Couchbase Sync Gateway** is the one product shipping the literal rule — and it is the answer in a
  single product: a declared client offline window (`client_partition_window_secs`, default 30 d) that
  the metadata purge interval must exceed. But it is not E2EE and it deletes tombstone *metadata* after
  the body is gone. **A lever row *is* the payload** — there is no split to exploit.

**The reframing that survives the collapse of the `VACUUM FULL` claim**, and which the card should be
rebuilt on: *a lever tombstone costs a full sealed record (~2.3 kB), not tens of bytes — because sealing
overhead is per record. That is not a GC problem; it is a "the tombstone is not cheaper than the record"
problem.* A deletion makes the corpus permanently *larger*, and no server-side mechanism can notice.

If lever ever does add a reclaim, three things are non-negotiable and all three come from the sources
above: a **declared offline window**, a **floor/generation marker** so a stale client can *detect* that
it missed deletions, and a **full-resync hatch** that makes a stale view worthless rather than dangerous.
Without all three it is a data-corruption bug with a long fuse. Note also that lever has **no reset** —
no `_freshStart()`/`wipeServer()` equivalent — which is the escape hatch that makes server-side bounds
survivable elsewhere.

### Q4. The trigger and the metric

**There is no authoritative dead-tuple threshold, and the honest answer is that one does not exist.**
The PostgreSQL documentation contains no bloat-percentage threshold of any kind. Published figures span
10% to "above 100%", and they disagree because they use **different denominators** — dead/live,
dead/(live+dead), `(table_len − tuple_len)/table_len`, or free-space fraction. Three of those can differ
by 2–3× on the same table. postgres.ai also warns that estimation-based checks produce phantom bloat
("I saw cases with up to 40% of phantom bloat in freshly created tables").

**A threshold quoted without its denominator is meaningless**, and nearly every published figure omits
it. The one defensible derivation: autovacuum's own trigger is `threshold + 0.2 × reltuples`, so the
trigger that matches the system's behaviour is *"dead tuples materially above what autovacuum would have
fired on"* — and it **scales with table size by design**. A 4,000-row table at 43% dead is fine; a
50M-row table at 4% is fine. Any absolute percentage is the wrong shape for this table, and any number
lever picks is local policy and must say so.

**The metric must be TOAST-inclusive, or it measures nothing.** Two verified facts drive this:

- `pg_stat_user_tables` **excludes `^pg_toast`** (PostgreSQL 16 `system_views.sql`, read directly). The
  TOAST relation is never its own row; the only TOAST signal in the stats views is `toast_blks_read` in
  `pg_statio_all_tables`, which is cache I/O, not size.
- `pg_relation_size` returns the main fork only; **`pg_total_relation_size` and `pg_table_size` already
  include TOAST.** The widely-repeated "add the TOAST table explicitly" advice is a workaround for people
  using `pg_relation_size`. The divergence between `pg_relation_size` and `pg_total_relation_size` *is*
  the TOAST signal, and it is cheap.

**`pgstattuple` is the only thing that measures real bloat, and it must not be polled.** It "always
performs a full-table scan" (its docs), though it takes only a read lock, so it does not block readers or
writers. The hazard is I/O and buffer-cache eviction. Every source that addresses cadence says the same
thing: postgres.ai — "there is little sense in running them often, as bloat levels don't change
rapidly"; index-management.org and coddykit — "never on a polling loop". It also **does not walk TOAST**
(`calculate_toast_table_size` is called only from the `pg_table_size`/`pg_total_relation_size` path in
`dbsize.c`), so `pgstattuple('sync_records')` measures the heap and misses the payload. And note
`pgstattuple_approx` "does not work on indexes or TOAST tables" — so neither variant sees where the bytes
are without naming `reltoastrelid` explicitly.

**`n_dead_tup` has three independent ways to read ~0 while the table is badly bloated**, which is why it
cannot be the sole trigger:

1. **The reset.** Immediately after a `VACUUM` it reads ~0 — *while the file is at its bloated
   steady-state size.* This is the documented goal, and it is the exact state a TOAST-heavy upserted
   table spends most of its life in.
2. **The lag.** The docs are explicit: "it is an eventually-consistent count updated by each `UPDATE`,
   `DELETE` and `INSERT` operation."
3. **It counts tuples, not bytes** — and it excludes TOAST, which is where the bytes are.

**What an in-process sweeper can and cannot do.** `cmd/lever`'s sweeper pattern transfers almost
mechanically, and a new sweeper is a ~1-file addition (`cmd/lever/sweeper_bloat.go`) plus a field pair on
`backgroundSweepers`. It **can** cheaply sample `pg_stat_user_tables` + `pg_class` +
`pg_total_relation_size` (a catalog read: no heap scan, no table lock, sub-millisecond — exactly what
postgres_exporter already does on every scrape), track TOAST-inclusive size trend, watch freeze age with
a `reltoastrelid` join (which **no exporter does**), and detect "autovacuum is not keeping up" from the
`(autovacuum_count, n_dead_tup, last_autovacuum)` triple.

It **cannot** be the bloat measurement (that needs `pgstattuple`, which must not be polled), cannot see
TOAST dead tuples at all, **cannot alert** (there is no `/metrics` endpoint and no metrics registry in
the tree; `prometheus/client_golang` would be a fifth direct dependency, which `AGENTS.md` routes to the
board), and **cannot act** — every remediation is heavier than a sweeper, and a sweeper that ran
`VACUUM FULL` on a timer would be a self-inflicted outage.

**So the deliverable is a log line, not a metric**, and its honest label is *a stale-autovacuum and
size-trend tripwire*, not a bloat detector.

**Two hazards this repo has already been burned by, both directly on point:**

- **Three test pins must be edited by hand and all three stay green if you don't.** `sweepers.go:346-355`
  states it as a measured hazard: "NOTHING reddens automatically when a seventh sweeper is added here."
  The pins are `TestRunBackgroundSweepersJoinsEveryGoroutine` and
  `TestRunBackgroundSweepersJoinsEverySweeperInTheDocumentedOrder` (in `sweeper_background_test.go`) and
  the count pin in `notify_worker_lifecycle_test.go` — which records that "this pin was green while the
  presence sweeper shipped unjoined." A timing pin is **unbuildable** (the window is 160 ns–1.35 µs).
- **A knob with no read site is a defect this repo already shipped.** `LEVER_PRESENCE_SWEEP_INTERVAL` was
  "parsed, validated, rendered in the startup line and read by nothing"; `deleted_sweeper.go:28-30` calls
  the result "a **LIE**". A metric nothing samples reproduces exactly this.

**Where sweepers live — the card's wording sends work to the wrong package.** The card says "a sweeper in
the tree, in the shape `internal/store`'s existing sweepers take." **There are no sweepers in
`internal/store`** (`grep "func .*) Sweep" internal/store/*.go` → zero). Sweepers are in **`cmd/lever`**,
and the ownership rule is absolute: `ARCHITECTURE.md:264-277` — "every goroutine `cmd/lever` starts is
started in `cmd/lever` and joined by `runBackgroundSweepers`, and `internal/server` starts none … a
sweeper started there would outlive the store it sweeps, which is a use-after-close rather than a leak
and no health check shows it." The accurate phrasing is **"in the shape `cmd/lever`'s existing sweepers
take, over a new `*PG` method."** The store method goes on `*PG` alone — the `Store` interface is four
methods and has not grown since 0002, so `Disabled` gains no stub and the no-Postgres boot property is
untouched. Join order is pool-capable-first, so a store-querying sweeper joins in the first four.

**The dependency constraint does not bind.** Every route above stays at four dependencies: pure SQL, an
ops-side tool, a sweeper goroutine (stdlib only), a config knob, or a hand-rolled JSON metrics registry.
`pg_repack` is free too, but not installable in the CI's plain `postgres:16-alpine` (`Makefile:250`) —
which matters if a test is wanted.

### Q5. `/healthz` and `/readyz` cannot see this, and that is by design

`/healthz` returns a static `{"status":"ok"}` and its handler parameter is blank — it touches nothing,
including the store. `/readyz` does one bounded `Ping` with a 2 s timeout. Neither can report a growing
table, and `docs/api-v1.md:1636` already concedes it: "a long-lived corpus grows **a hole no status code
in this file reports**." Bloat is also not a *readiness* condition — it does not make the process unable
to serve, so it belongs in neither probe. A metric here is a **new** surface, not an extension of an
existing one; `docs/research/production-hardening.md:457-475` has already costed the zero-dependency
hand-rolled version, but folding a metrics registry into this card would make it two features.

## Evidence

**PostgreSQL, read directly.** `REL_16_STABLE/src/backend/catalog/system_views.sql` (the `^pg_toast`
exclusion — verified by fetching the file); `src/backend/access/heap/vacuumlazy.c`
(`lazy_truncate_heap`, `should_attempt_truncation`, `REL_TRUNCATE_MINIMUM`/`_FRACTION`);
`src/backend/access/heap/README.HOT` (the two HOT conditions, and "indexed column" including partial-index
predicates); `src/backend/commands/cluster.c` + `vacuum.c` (`VACUUM FULL` *is* `CLUSTER`, and the TOAST
content-swap); `src/backend/utils/adt/dbsize.c` (TOAST walked only on the `pg_table_size` /
`pg_total_relation_size` path); `src/include/access/heaptoast.h` (the 2,032-byte crossover, which matches
the tree's own figure). Docs: §24.1.1–24.1.6, §27.2, §66.2–66.7, §13.3.1, §5.10 `fillfactor`,
`sql-vacuum`, `sql-reindex`, `sql-cluster`, `runtime-config-autovacuum`. **PG 19 `sql-repack`** (and its
verified absence from 16/17/18).

**pg_repack, from source.** `reorg/pg_repack` at `ver_1.5.3` — `bin/pg_repack.c` (the three
`ACCESS EXCLUSIVE` acquisitions, `lock_exclusive`'s retry/cancel/terminate escalation, the "wait for all
open transactions" loop, the option table confirming `--nearly-locked` **does not exist**),
`bin/pgut/pgut.c` (**`SIGINT` is the only signal handler** — `SIGTERM` and `SIGKILL` leave the trigger
attached and logging every DML statement forever), `lib/repack.c`, `lib/pg_repack.sql.in`,
`lib/pg_repack.control.in` (no `trusted = true`). Issues #8, #135, #467. Field reports: GitLab's
runbook and INC-13562/INC-13766, boringsql, postgres.ai, Percona.

**Credibility caveat worth carrying:** the two strongest `pg_repack` benchmarks (boringsql, postgres.ai)
both centre on Antonin Houska, who wrote `pg_squeeze` **and** PostgreSQL 19's in-core `REPACK`. He is not
a neutral party on `pg_repack`. The numbers are internally consistent but the *framing* is not.

**E2EE products.** Mozilla Bugzilla 741694, 1422420, 1657536, 1657536 and `syncstorage-rs` defaults;
the Matrix client-server spec plus Synapse source; the Nextcloud E2EE RFC; Atuin's own docs; Couchbase
Sync Gateway's tombstone docs. Angle 3's full report is committed alongside this one as
`docs/research/e2ee-server-side-garbage-tombstones.md` (853 lines).

**Local.** `internal/store/migrations/0007_total_sync.sql` (the DDL and its comment set);
`internal/store/store_sync_manifest.go:104`; `cmd/lever/sweepers.go`, `sweeper_pairing.go`,
`sweeper_claim.go`, `sweeper_background_test.go`; `internal/server/handlers_health.go`,
`handlers_readiness.go`; `internal/config/config_load.go`; `docs/runbooks/settings-key-compromise.md`
(the only runbook in the tree, and its shape); `Dockerfile`.

## Unresolved contradictions

1. **`total-sync-design.md:88` vs the four places that quote it.** Resolved *against* the quotes: the
   measurement says `VACUUM FULL` worked. But note `0007-total-sync-e2ee.md:12` states the design doc
   "**is not edited by this record: it stays as written**", so a correction to `:88` collides with a
   stated freeze. The route exists — ADR 0007 already carries "Correction four" (`:621`) and
   "Correction five" (`:631`) — but leaving `:88` intact-but-superseded and correcting the four
   downstream quotes plus the ADR is a decision for the plan session, not a mechanical edit.
2. **Whether the defect is real at all.** "Storage is not self-cleaning" may be true, and the
   TOAST-inclusiveness argument makes it *more* likely than the card claimed. But no measurement in this
   report establishes that `sync_records` **is** bloated in practice. The three queries that would
   settle it are in Gaps.
3. **`pg_repack`'s `SIGTERM` safety.** GitLab's runbook says it is safe twice; pg_repack's source has no
   `SIGTERM` handler. I trust the source, but GitLab cites its *own wrapper's* cleanup, and I did not run
   either. Use `kill -INT`, never `kill`.

## Gaps

**The handoff. Read this first in the next session.**

1. **The measurement that must exist before the reclaim strategy is chosen.** No Postgres is available on
   this machine (no `psql`, no `postgres`, no `initdb`, no Docker), and the earlier scratch PG 16.16 is
   gone. **Every number in this report that concerns actual bloat is inference from documented
   constants, not a measurement.** Before scoping any reclaim work, run these three against a corpus
   shaped like the real one, and record the SQL this time:
   ```sql
   -- 1. Is there bloat, and is HOT happening at all?
   SELECT n_live_tup, n_dead_tup, n_tup_upd, n_tup_hot_upd, n_tup_newpage_upd,
          last_autovacuum, autovacuum_count
   FROM pg_stat_user_tables WHERE relname = 'sync_records';
   -- 2. THE NUMBER THAT MATTERS: physical vs live, TOAST SPLIT OUT.
   SELECT pg_size_pretty(pg_relation_size(oid))           AS heap,
          pg_size_pretty(pg_relation_size(reltoastrelid)) AS toast,
          pg_size_pretty(pg_total_relation_size(oid))     AS total
   FROM pg_class WHERE relname = 'sync_records';
   -- 3. Exact dead bytes — on-demand only, never on a timer, and name the TOAST relation too.
   SELECT * FROM pgstattuple('sync_records');
   ```
   **Decision rule:** `heap + toast` ≫ live payload bytes ⇒ real bloat, and this card has evidence. Those
   ≈ live bytes ⇒ no bloat, and the card's premise is unproven. `n_tup_hot_upd = 0` with `n_tup_upd`
   large confirms the structural non-HOT finding in Q2.
2. **Correct the misreading in five places, consistently**: `docs/api-v1.md:1631-1637`;
   `docs/decisions/0007-total-sync-e2ee.md:462`, `:519-522` and `:623-624`;
   `docs/research/total-sync-design.md:89`, `:362`, `:406-407`. Plus
   `docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md:495`, which
   carries the same scope-deferral to this card. Note `:623-624` asserts the card was filed "with the
   measurement attached" — **there is no measurement attached today**, and that assertion is false.
3. **Fix the card's own wording** before it scopes work: sweepers are in `cmd/lever`, not
   `internal/store`, and the card's rescope instruction to re-measure the corpus is moot (Q: the rescope
   is also wrong).
4. **Split the card.** Half A — the measurement and the trigger/metric — is scopable now. Half B — the
   reclaim strategy — is **blocked on Half A's numbers** and should not be planned until they exist.
   Planning B first means designing against a premise this report has just dismantled.
5. **No runbook precedent for this subject exists.** `docs/runbooks/` holds one file
   (`settings-key-compromise.md`, 189 lines, no front-matter, two code fences, numbered imperative steps
   each carrying its reason). `docs/deployment.md` is TLS-only and `docs/key-inventory.md` is
   secrets-only. **Nothing in `docs/` is about disk, capacity, bloat or growth** — a reclaim runbook is a
   new document class here and needs the four inbound links the existing one has
   (`README.md:394`, `ARCHITECTURE.md:460`, `deployment.md:11` and `:319`, `key-inventory.md:168`).
6. **The autovacuum-tuning recommendation is unmeasured.** Q2 recommends lowering
   `autovacuum_vacuum_scale_factor` on `sync_records`, derived from the documented default, not from a
   measurement of this table's churn. It is retro-fittable without touching `0007` (a storage parameter
   is not a schema change, and a new migration is additive-only), but the right value is a measurement
   question, and this report cannot answer it.
7. **Unverified, and load-bearing for anything that acts on it:** no published `pg_repack` runtime
   exists below 13 GiB; no measured swap-window duration at lever's scale; the GitLab incidents were read
   from a runbook and a corrective-action ticket rather than the incident reports.