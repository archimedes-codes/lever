-- 0005_devices_scope.sql — one NOT NULL scope column on devices, written at claim time.
--
-- ADR: docs/decisions/0005-device-token-scope.md — supersedes ADR 0002's scope deferral.
--
-- THE WINDOW THIS SHIPS INSIDE, AND WHY SHIPPING NOW IS THE CHEAP DIRECTION. ADR 0002 called the
-- timing load-bearing: "the window closes at the first successful claim", because
-- ClaimPairingCode is the one path that inserts a device, and the first device to pair converts
-- an additive ALTER into a retrofit against live credentials. That window is open — no deployment
-- issues device tokens yet — and this file ships inside it, the column additive and the claim
-- writing it in the same statement, so no device row is ever born without a scope. The
-- retrofit nobody performs is therefore never needed. Clerk's sentence is the thing being
-- avoided, quoted from its M2M token docs: "When you modify machine scopes, the changes only
-- apply to newly created M2M tokens." A scope that only applies to tokens minted after it is a
-- scope with an unmanaged population behind it, which is exactly what the window exists to
-- prevent.

-- WHY THE DEFAULT IS A CONSTANT HERE AND IN internal/auth, NOT A SHARED IDENTIFIER.
-- internal/store may not import internal/auth — ARCHITECTURE.md's dependency rule, restated in
-- store_devices.go's file header and in store_pairing.go's — so the string "lever:device" is
-- written three times on purpose: as this DEFAULT, as store's defaultDeviceScope constant, and
-- as auth.ScopeDevice on the verification side. This paragraph is where a reader looks to learn
-- that the duplication is deliberate rather than an oversight. Changing one of the three without
-- the others does not fail a build, and it makes every device's scope unmatchable against the
-- constant the verifier compares it to, which is a lockout with no migration that could repair
-- it.

-- NOT NULL DEFAULT, AND THAT IS THE OPPOSITE OF 0003's DELIBERATE CHOICE. 0003 refused
-- `DEFAULT now()` for devices.last_used_at because it "would claim every existing device was
-- just seen, which is a lie about data the column cannot know". A scope default claims nothing
-- false: there are no rows to backfill, because the window above is open, and every device
-- lever will ever mint holds the default until a mint route says otherwise. A reader who reads
-- only 0003 will expect the opposite decision here, and the reason the two differ is that one
-- default invents a history while the other states a policy.
--
-- NO pairing_scope COLUMN "FOR THE FUTURE". Nothing in this card writes or reads one, and the
-- rule quoted below forbids schema for a query that does not exist — the same argument this
-- whole card is built on. Per-code scope is the follow-up card's additive ALTER, and this file
-- is where a reader looks for the schema decisions it declined to make.

-- NO INDEX, DELIBERATELY, under the rule 0002_users_and_owner.sql sets: "an index on a column
-- that is NULL for every row today would be pure write amplification. Add one when a query
-- needs it, not before." No query in this card filters or sorts on scope. The same file also
-- forbids a third index on devices ("do not add a third"), so an index here would need two
-- rules set aside at once, and the column this file adds is the one 0002 named as the cheap
-- direction: "a pure additive ALTER when it is decided".

-- There is NO down migration. migrations.Down returns DownUnsupported (runner.go), so this
-- column is permanent and rolling back is a forward-fixing migration. Card tsk_013d394a owns
-- that policy, and this card does not decide it.
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS scope text NOT NULL DEFAULT 'lever:device';