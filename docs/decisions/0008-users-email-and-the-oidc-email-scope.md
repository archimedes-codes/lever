---
status: accepted
date: 2026-12-14
superseded-by:
---

# The recipient of a notification is the user's verified OIDC email of record, `users` gains `email` and `email_verified`, and the OIDC scope widens to `openid email` — reversing one bullet of ADR 0003

**The evidence base is `docs/research/notifications-v1-delivery-and-contract.md`**, five
researcher angles dated 2026-12-14, marked `status: current`. It is not edited by this record.
Card `tsk_9c72cb5f-5d9c-4a16-9463-72aa7048844e` owns this decision; the schema it lands is
`internal/store/migrations/0008_users_email.sql`, whose numbered section comments argue each shape
decision in full, exactly as ADR 0007 points at its own migration for the total-sync tables.

**The decision, in one line.** lever notifies the owning human, so it has to know an address, and
the address is the `email` claim of the OIDC identity that provisioned their `users` row — recorded
alongside the provider's own `email_verified` claim, and used **only** to decide whether to send.
Two nullable columns, one global scope widening, and no new dependency.

**This record REVERSES one bullet of ADR 0003 and AMENDS nothing else.** `superseded-by` stays
empty on this file and on 0003's, because 0003's other six decisions all stand untouched: the
server-side session model, subject scoping by a configured label, the choice of go-oidc/v3, the
label policy, the state-cookie binding and the callback budget. ADR 0003 gains an `amended:` key
and an `## Addendum`, which is the mechanism 0001's `:18-21` and 0002's `:64-68` already use for
amending without superseding.

**This is NOT "the research was wrong again."** The honest framing is narrower and it is the one a
reader should be able to check. ADR 0003's bullet rests on two premises that were true when it was
written, and neither still is:

> - **`users` stays minimal.** No email, no display name. The driver list is still empty —
>   notifications go to channels the human configures, not to their OIDC email of record — and
>   adding a column because the website now *could* populate one is the exact trap ADR 0001's
>   research F8 asymmetry was written against. This decision is **live, not deferred**: the
>   deferral that ADR 0001 recorded was about a website that did not exist, and now that one
>   does the answer is still no.

— `docs/decisions/0003-human-session-and-federated-subject-scoping.md:127-132`, quoted verbatim
rather than paraphrased, because a reversal that reads as a quiet contradiction is exactly the
thing `docs/decisions/` exists to prevent (ADR 0007's own rule).

The two live premises, and what happened to each:

1. **"the driver list is still empty."** It is not. Notifications exist in this tree as a seam
   with a `Notifier` interface, a log channel and an SMTP channel, and the card this record serves
   gives lever its first reason to send mail to a human rather than to a channel they configured.
2. **"the answer is still no."** The owner decided otherwise, and this record is the record of
   that decision rather than a justification for it.

`0002_users_and_owner.sql`'s own `CORRECTION` block already dismantles research F8's
generalisation twice, on measurement, and this record does not revisit that argument. F8 was about
the *cost asymmetry* of adding a column later; the cost asymmetry has not changed and is not
reopened. What changed is that a column nobody could populate is now a column a shipped feature
reads.

## Decisions

**1. The recipient is the OIDC email of record, gated on `email_verified == true`.** The owner's
decision, and the gate is recorded here WITH ITS KNOWN COST rather than deferred to a bug report.

The cost, stated in as many words as the consequence deserves: **authentik from 2025.10 ships
`email_verified` as `false` by default.** lever's only documented example provider therefore sends
nothing, silently, until an operator turns address verification on in that provider's
configuration. This is a **silent no-op by design** and not an outage: a delivery whose recipient
cannot be resolved answers 204 with the notifier uncalled, which is the status the notifications
card's own contract assigns to it. A reader who meets "lever sent no mail" in production should
check the provider's verification setting before checking lever's code.

The alternative — treating an unverified address as good enough — was refused because Microsoft's
framing of the claim is the industry position and lever is not going to argue with it: the claim is
good for "a suggestion or prefill in your UX" and "Never use it for authorization or to save data
for a user". Saving it is this record's explicit departure from that advice, made knowingly, and
the gate is what keeps the departure small.

**2. `email_verified` is decoded by a local `stringAsBool` type, never a plain `bool`.** This is a
measured decision and the measurement is the reason the type exists.

`json.Unmarshal` of `"email_verified":"true"` into a `bool` field returns

```
json: cannot unmarshal string into Go struct field claims.email_verified of type bool
```

which `internal/oidc`'s `Verify` turns into a verification error, which the OIDC callback turns
into **one 401 for every login from that provider** — a total login outage that reads as a broken
deployment rather than as a type mismatch. `*bool` does not help; it errors on `"true"` too.

go-oidc carries the identical workaround for the identical reason (`oidc/oidc.go`'s
`stringAsBool`), and keeps it **unexported**, so lever writes its own twelve lines against
`encoding/json`, which `verify.go` already imports. **Zero dependency cost**, which matters against
the four-direct-dependency ceiling AGENTS.md sets.

The two halves of the mechanism are separate and both are tested separately, because a single test
path would prove only one of them: the `*` on the `*stringAsBool` FIELD type is what makes an
absent or `null` claim stay unverified without reaching the method at all (`encoding/json` never
calls `UnmarshalJSON` for a null written into a pointer), and the METHOD is what refuses every
literal that is not `true`/`"true"`/`false`/`"false"` — including `1` and `"yes"`.

**3. `flowScope` widens GLOBALLY to `"openid email"`.** One line, zero plumbing, and a stated
cost.

Under `scope=openid` alone no major provider returns an `email` claim at all: Google documents
`email` as "provided only if you included the `email` scope", Keycloak needs its built-in `email`
client scope, Entra ID needs an optional claim, and GitHub's OIDC token carries none. So the
widening is not an optimisation, it is the difference between an address existing and not.

The cost: it changes the provider consent screen for **every** deployment at once, including the
ones that never notify anybody, because no per-provider scope configuration exists
(`ProviderConfig` has no scope field). Per-provider scope is 6+ sites and is not this card. The
constant is the only build site — `grep -rn flowScope` returns the comment, the const and one
`query.Set` — which is what makes the global widening one line rather than a refactor.

**4. The gate is a DELIVERY decision, never a login decision.** This is the decision with the
largest "and here is why not the obvious alternative" behind it, so it is written out.

`email_verified == true` is enforced in the delivery lookup's `WHERE` clause and nowhere else. A
login refusal would have to arrive as the callback's single indistinguishable failure response —
`oidc_handlers.go`'s own rule at its head is that provision-vs-reject must be indistinguishable,
and every verification failure already maps to one audit reason and one 401 — so refusing a login
over an unverified address would leak **which humans have verified addresses** through a
timing-and-count side channel. That is lever's indistinguishability property spent to save
nothing: the address is still recorded either way, and the delivery simply does not happen.

**5. `email` is the first MUTABLE column in `users`, and there is no audit history for it.** The
upsert's `DO UPDATE` arm now sets `email = EXCLUDED.email`, so the address refreshes on every
login — which is what a human who changed address at their provider needs, and which is also why
`upsertUserSQL`'s comment had to be rewritten rather than extended. It used to justify the arm as
"a no-op on the pair that conflicted"; that was true of the label, which is half the conflict key
and therefore equal on every conflicting row, and false of the address from the moment it was added.

No other `users` column changes after it is written, so there is **no in-repo precedent for an
audit history of one**, and this record does not invent one. A card that needs to know when an
address changed is adding that history, not reading it off a column.

**6. No unique index on `email`, on four grounds.** The four are enumerated a–d in
`internal/store/migrations/0008_users_email.sql` section 3, which is where each ground's own rejected
alternative is argued; this record states the same four in one paragraph and points there rather than
restating the argument twice. OIDC Core §5.1 says of the `email` claim
"The RP MUST NOT rely upon this value being unique", and a uniqueness constraint is the strongest
possible reliance. Google's own OIDC documentation says "Don't use email address as an
identifier". Shared mailboxes and `+alias` patterns are legal addresses, so a UNIQUE turns a
shared address into a login failure for the second human to arrive. And `0002_users_and_owner.sql`
sets the rule the tree follows: no index without a reader — the one query that reads these columns
is keyed on the primary key, so an index on `email` would never be consulted.

**7. No new dependency, and no new `LEVER_` variable.** Every import this card adds is the standard
library — `encoding/json`, already imported by `verify.go` — so the direct-dependency count stays
at **four**: `chi/v5`, `pgx/v5`, `x/time` and `go-oidc/v3`. AGENTS.md is emphatic that "a FIFTH
direct dependency is a board decision, not an implementation one", and an email-parsing library
would have been a fifth.

The 320-byte address cap in `UserService.Provision` is a constant beside its use rather than a
knob, on `maxSettingsBytes`' stated ground: nothing branches on the value, so a configuration key
would buy configurability for a number no decision reads. A new `LEVER_` key costs roughly seven
mandatory edits across five files, which is a cost paid for nothing.

**8. The address is never logged.** `Identity.String()`, `User.String()` and
`UserService.Provision`'s `"provisioned user"` debug line all render no address. The debug line is
the one on the writer path, it runs at Debug which `Makefile`'s run target enables, and an address
there would be personal data in a log on every login. AGENTS.md's rule is about secrets and an
address is not one, which is exactly why the decision is pinned by a test
(`TestProvisionLogsNoAddress`) rather than left to review.

## Consequences

- **`users` gains two nullable columns and no index.** `email text` and `email_verified boolean`,
  both nullable with no default, because a default "would claim every existing device was just
  seen, which is a lie about data the column cannot know" — 0003's own words, reused. A default of
  `false` for the flag is worse, because it collapses "unverified" and "never asked" in a column
  whose job is to tell a delivery gate which rows to mail.
- **Both columns are PERMANENT.** `migrations.Down` returns `DownUnsupported`, so there is no
  rollback and removing either is a forward-fixing migration. Stated rather than discovered. The same
  permanence binds the ADDRESS in the other direction: it changes silently on every login under the
  one-line `DO UPDATE` arm, and no other `users` column is mutable, so there is no in-repo precedent
  for an audit history of one to copy.
- **This is a NEW migration file and not an edit of 0002 or 0004**, and the rule that forecloses
  the alternative is quoted here WHOLE — no ellipsis — because the clause an ellipsis would drop is
  the clause that ENFORCES the rule rather than merely recommending it:

  > **THE PRIVILEGE DOES NOT REPEAT.** By the time 0008 exists, applying it is the only forward path
  > and `migrations.Down` still refuses, so a card that finds a missing column in an applied
  > migration forward-fixes with a new file and never by editing the one behind it.

  — `docs/decisions/0007-total-sync-e2ee.md:686-688`, ADR 0007's Consequences. 0007 carries the
  sentence in TWO near-identical places and this record quotes the ADR's, because the ADR's is the
  one that names `migrations.Down`. `internal/store/migrations/0007_total_sync.sql`'s section-12
  foot (`:311-314`, the "section-12 footnote" this bullet used to name) withdraws the same privilege
  in the same words MINUS that clause, which is the shape an ellipsis produces: the rule reads as
  convention and the reason it is not one is missing. Section 4's foot of that same file quotes the
  ADR's version for that reason, so both files say the same thing. The rule is enforced rather than
  conventional for the reason 0007 gives for quoting reversals verbatim: "a reversal that reads as
  a quiet contradiction is exactly the thing `docs/decisions/` exists to prevent". 0002 and 0004
  have been applied by every deployment that has ever run lever.
- **The writer path widened end to end, and the wiring is the part worth a test.**
  `store.User` and `auth.User` both gain `Email *string`; `auth.UserStore.UpsertUser` and
  `UserService.Provision` both take `(email *string, emailVerified bool)`; `web.Provisioner` and
  `cmd/lever`'s `provisionerAdapter` both widen too, because `oidc_handlers.go`'s
  `cfg.Users.Provision(…)` is the **only** production path from a verified identity to the writer.
  A `Provision` that kept its two-string signature would leave every widened parameter present, the
  SQL binding them, and **every production login passing nil/false** — a permanently NULL
  `users.email` with nothing anywhere failing. Three tests exist for that failure mode alone:
  `internal/web/oidc_callback_test.go`'s callback-level proof, `cmd/lever/web_test.go`'s adapter
  proof, and `internal/store`'s data-level read-back of all three bound values.
- **Three interchangeable strings is a hazard this card created, and it is named rather than
  hidden.** `UpsertUser(ctx, label, email, subject)` and `UpsertUser(ctx, label, subject, email)`
  both compile. The data-level proof reads all three columns back out of the row rather than two.
- **`internal/oidc`'s `Identity` grew two fields and its `String()` did not**, and
  `Identity`'s type doc no longer claims an Identity is "safe to log" outright. It never was once
  it carried an address, and the doc said so in the one place a reader would meet it.
- **ADR 0001's and 0003's "no email" claims are amended, not deleted.** 0001's bullet about the
  `users` column list and 0003's "no email, no display name" bullet both stand as records of what
  was decided and when; each gains an addendum pointing here. The display-name half of both is
  untouched and still stands.
- **`internal/sync` stays unimported**, and nothing in this card touches it.

## Addendum — 2026-12-14: decision 1's recipient is resolved at DELIVERY rather than at SUBMISSION

**This ADR does not supersede itself, its `superseded-by` stays empty, and its body is not edited.**
Every one of its decisions stands — the address is the OIDC email of record, the `email_verified`
gate lives in the delivery lookup and never at login, the scope widens to `openid email`, and no new
`LEVER_` variable is added for a value nothing branches on. The amendment is recorded here rather
than made by rewriting accepted text, which is the mechanism 0001's `:18-21`, 0002's `:64-68` and
0003's `:212` already use.

**WHAT CHANGED IS WHEN THE ADDRESS IS READ, AND IT IS A CHANGE THIS RECORD'S OWN SECTION 5
PREDICTED.** Decision 1 says the recipient is the owning human's verified OIDC email of record, and
that is still true. What moved is the MOMENT:
`docs/decisions/0009-notification-queue-and-deployment-scoped-channels.md`
lands `notification_queue`, whose row stores `user_id` and `kind` and NO ADDRESS, so
`store.PG.NotifyAddress` is now called by the WORKER at delivery rather than by the handler at
submission.

**The reason is this record's own section 5, which is why the addendum is short.** It already makes
`users.email` the first MUTABLE column in `users` — the `DO UPDATE` arm of `upsertUserSQL`
"REFRESHES it on every login … a human who moved address is notified at the new one". An address
frozen into a queue row at submission would be the one place that property does not hold, so
resolving at delivery is the choice this record's mutability argument implies rather than a new one.

**AND IT IS ALSO THE AT-REST ARGUMENT, which is the half that decides it.** A `to` column on the
queue would void the at-rest property for ONE column: a `pg_dump`, a snapshot, a WAL archive, a
replica or a read-only role would yield every human's email address, which is the leak
`internal/settings/settings.go` argues the cipher prevents. Storing `user_id` keeps that property
intact and needs no new key. `notification_queue` is argued in full in
`internal/store/migrations/0009_notification_queue.sql`'s section 2.

**WHAT DOES NOT CHANGE, and the enumeration defence is the part worth naming.** The four miss causes
— no email value, an unverified one, no such user, and a lookup answering `found == true` with an
empty address — are still ONE answer, and `204` still means "nothing was queued". A queue must not
turn "unaddressable" into a distinguishable answer, or a dead-letter row leaks which humans have no
address. The route now answers `202` or `204`, and which one it answers is information: `204` means
nothing was written.

**The authentik cost recorded in decision 1 is unchanged and is now slightly more visible.** A
deployment whose provider sends `email_verified=False` still sends nothing, silently — but no
dead-letter row accumulates for a human who was never addressable, and the absence is the same
absence it always was. That is a property the queue would have destroyed if the miss arm had been
made distinguishable, and it is pinned in `internal/server/notifications_queue_test.go`.