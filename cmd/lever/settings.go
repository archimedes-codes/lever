// The at-rest cipher's construction: the one line of the composition root that
// turns LEVER_SETTINGS_MASTER_KEY into something a route can use. The variable is
// named here rather than only in internal/config because this file is the place a
// reader looks for "where does the key go", and the answer is: nowhere else — it is
// decoded below and handed to settings.New, and it is never logged.
//
// WHY IT IS A FILE OF ITS OWN. AGENTS.md's rule is one subject per file, named for
// its subject, and the subject here is the settings cipher. main.go is the
// composition root, and it already sits close to AGENTS.md's 600-line
// tripwire — cmd/lever/web.go:4-7 makes the same point about the same file — so a
// feature that will grow (the pairing half arrives one wave later, in
// buildSettingsService) gets its own file rather than more lines in the
// composition root. buildOIDC, buildWeb and buildUsers took the same path out of
// web.go for the same reason.
//
// WHY IT DOES NOT IMPORT internal/server, AND WHY THAT CHANGED IN A LATER WAVE.
// When this file was written server.SettingsService did not exist yet, so a builder
// here returning or naming it would not have compiled in its own worktree — and a
// later wave editing an earlier wave's file is fine while the reverse is not. The
// pairing of the cipher with the store is buildSettingsService below, added by the
// task that mounts the route, and THAT is where the two nil causes — "no database"
// and "no key" — become one answer.
//
// WHAT IS NOT HERE, AND WHY. There is no key derivation and no crypto in this
// file: internal/settings owns the derivation (one DEK per user, HKDF-SHA-256 from
// the master key, AES-256-GCM, the user id bound into the AAD) AND the decode rule
// that turns the configured value into 32 bytes, and internal/config owns the
// shape check and the masking. What is left for the composition root is exactly
// the thing only the composition root can do: decide whether the key is present,
// and hand the key to the leaf that uses it. decodeMasterKey below is the thin
// caller of settings.DecodeMasterKey, and it is here for one reason only — this
// is the file a reader opens to find out where the key goes, so the sentence
// "the value is decoded here and handed to settings.New" has to be true of this
// file rather than of a package two directories away.
//
// The key is never logged here, never logged anywhere else, and never rendered in
// an error: config.Safe() masks it as [set]/[unset], the load-time validator leaves
// Error.Value empty for it, and this file has no log line at all — see the
// buildSettings doc for why that is a decision rather than an omission.

package main

import (
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notifycred"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// The two spellings of the master key, as lengths in CHARACTERS. They are the
// same two numbers internal/config's validateSettingsMasterKey enforces at load
// time and settings.DecodeMasterKey decodes by, duplicated rather than exported:
// exporting them would put an AES key length in config's public API, and the
// decode rule itself no longer lives here.
//
// WHAT STILL READS THEM: the tests, and only the tests. ONE of them fails loudly
// on drift: TestBuildSettingsDecodesEitherSpellingOfTheKey in settings_test.go
// asserts its two fixtures' LENGTHS against settingsMasterKeyLen and
// settingsMasterKeyBase64Len before it decodes either, so a fixture that drifted
// out of the shape the rule accepts fails there instead of quietly testing
// nothing. TestConfigAndSettingsAgreeOnEveryMasterKeyShape does NOT — its two
// accepted values are hard-coded literals, not values built from any length, and
// its loop asserts that the two rules AGREE about each value, the decoded byte
// count and the decoded bytes, but no fixture length. A fixture drifted to 33
// characters would leave that test green: config_settings_test.go already
// EXPECTS both rules to refuse 33, so agreement is satisfied and nothing moved.
// Only that test's REJECTED-shape rows are built by length, and catching a moved
// rule is trivial next to catching a drifted fixture.
//
// SO NOTHING HERE IS A PACKAGE-WIDE GUARANTEE. Literal-lengthed master-key
// fixtures live outside every test above — internal/server's
// settings_fake_store_test.go and this package's settings_e2e_test.go each hold
// one and neither ever passes it through DecodeMasterKey — and nothing in the
// tree pins these two constants against internal/settings' own dekLength and
// base64 length. TestConfigAndSettingsAgreeOnTheLengthConstants pins
// config-vs-settings, not this package-vs-settings. The duplication is
// DELIBERATE, for the reason above; what it leaves unheld is that
// settingsMasterKeyLen could move here and internal/settings would still decode
// to its own number, with nothing in the tree to say about it.
//
// The re-wrap fixtures build nothing from these constants either, which is
// exactly the gap that let two of them ship at 33 characters.
// TestRewrapFixtureMasterKeysDecode in rewrap_test.go is the guard over them —
// untagged, so 'make ci' runs it, and it checks their length against
// settingsMasterKeyLen directly rather than constructing a value from it. Its
// reach stops at that one file: it says nothing about internal/config, nothing
// about internal/server. No production code in this package reads them any more;
// decodeMasterKey delegates the whole rule.
const (
	// settingsMasterKeyLen is a raw key: 32 bytes is AES-256's key size.
	settingsMasterKeyLen = 32
	// settingsMasterKeyBase64Len is the same 32 bytes in base64 WITH padding:
	// ceil(32/3)*4 = 44.
	settingsMasterKeyBase64Len = (settingsMasterKeyLen/3 + 1) * 4
)

// buildSettings builds the at-rest cipher over the configured master key, or
// returns nil when no key is configured.
//
// IT TAKES NO STORE, AND THAT IS DELIBERATE EVEN THOUGH buildSettingsService
// below takes one. THE ONE NIL CASE IS !cfg.SettingsConfigured(), and the check
// order matters.
// earlier draft of this file asserted the store first, which made the "no key" case
// unreachable: a builder that took a store would answer nil for a keyless
// deployment with a database, and no test could tell the two apart. The key is
// checked first because it is the case a test can reach with any store at all,
// including the zero-value *store.PG the wiring tests use. Keeping the store OUT of
// buildSettings is what keeps that property testable with no database at all.
//
// The pairing of this cipher with the store is buildSettingsService below, and
// that is where the two nil causes — "no database" and "no key" — become one
// answer.
//
// settings.New returns no error, so there is no error path here at all: a wrong
// length is refused at load time (config.validateSettingsMasterKey), which is why
// this function has no failure mode to report.
//
// THE NIL IS NOT LOGGED, for the same reason buildDevices' is not: config.Load has
// already reported the key as [unset] on the startup line through Safe(), and a
// second line would be the same fact twice. It is ALSO not logged when the key IS
// present, which is the part worth stating: logStartup prints the masked map at
// Info on every boot, and a second line naming the key — even as a length or a
// prefix — would put a fragment of the master key in the journal, which is the one
// leak this feature cannot recover from.
//
// THERE IS NO LOGGER PARAMETER, and the reason is that there is nothing for one to
// do. An earlier draft carried one on the theory that internal/settings held it
// "for its own diagnostics"; that theory was false — the package had a logger
// FIELD and no log call site, so the parameter was a dead argument behind a
// comment that claimed otherwise. settings.Service now takes only the master key,
// and this function takes only the config, so a caller cannot pass a logger here
// and be told nothing happened.
func buildSettings(cfg *config.Config) *settings.Service {
	if !cfg.SettingsConfigured() {
		return nil
	}
	// The key is handed to the leaf decoded by LENGTH: a
	// settingsMasterKeyBase64Len-character value is base64, a
	// settingsMasterKeyLen-character value is raw bytes. That is the SAME rule
	// config.validateSettingsMasterKey applied at load time, and decodeMasterKey
	// below says why the decode lives in the composition root rather than inside
	// internal/settings.
	return settings.New(decodeMasterKey(cfg.SettingsMasterKey))
}

// buildSettingsService is the composition root's one line for the settings
// collaborator: the cipher from buildSettings above, over the SAME *store.PG
// buildDevices received. Both nil together, or neither — which is the two-cause
// property server.Deps.Settings' doc names, and it is the reason this function
// exists rather than a call to server.NewSettingsService inline in buildApp: the
// store type assertion is the "no database" half and buildSettings is the "no key"
// half, and only the composition root has both arguments in hand.
//
// IT RETURNS THE CONCRETE TYPE AND NOT server.SettingsStore, AND THAT IS A
// DECISION WITH A NAME. Deps.Settings is the interface, so this function's value is
// assignable to it either way — but returning *server.SettingsService keeps the nil
// a REAL nil. A nil *SettingsService returned as an interface would be a TYPED nil:
// a non-nil interface holding a nil pointer, which would fail the handler's
// `deps.Settings == nil` check and panic on the first call instead of answering
// 503. NewSettingsService returns an untyped nil for both of its halves, so the
// concrete return type is what makes that unreachability visible at the call site
// rather than a property of a constructor three files away.
//
// WHY server.SettingsService IS EXPORTED. cmd/lever names it here, and an
// unexported type in internal/server cannot be named from another package.
// cmd/lever/web.go's compile-time pin block is the precedent for a composition
// root naming a feature package's type.
//
// The two nil causes are NOT collapsed here and are NOT re-decided here:
// NewSettingsService returns nil when either half is nil, and buildSettings
// returns nil when no key is configured. This function adds only the type
// assertion, and its nil branch is buildDevices' — a store.Store that is not a
// *store.PG cannot back the three settings statements, which live on *store.PG.
//
// The nil is not logged, for the same reason buildDevices' and buildSettings' are
// not: store.Open has already warned at Warn level that LEVER_DATABASE_URL is
// unset and config.Safe() has already reported the key as [unset] on the boot
// line. A third line would be the same fact twice, and a line about the key at
// all is the one leak this feature cannot recover from.
//
// IT TAKES NO LOGGER EITHER, for the reason buildSettings' doc gives: nothing
// below it logs, so a parameter would be an argument with no reader. Callers that
// still hold a logger — buildApp does — simply do not pass one here.
func buildSettingsService(st store.Store, cfg *config.Config) *server.SettingsService {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return server.NewSettingsService(pg, buildSettings(cfg))
}

// decodeMasterKey turns the configured value into the 32 bytes the cipher uses.
//
// IT IS A THIN CALLER, and it used to be the rule. The branch — a
// settingsMasterKeyLen-character value is raw bytes, settingsMasterKeyBase64Len
// is base64 that must decode to exactly settingsMasterKeyLen bytes — lives in
// settings.DecodeMasterKey now, because internal/settings is the package that
// owns "what a master key is" and the rule was implemented in three places with
// only two of them agreeing on why. The drift that would cost is silent and
// severe: a value config accepts and this decodes differently yields a DIFFERENT
// but valid 32-byte key, every existing document becomes undecryptable, and the
// only symptom is a 500.
//
// The nil answer is still this function's and still not dead code. settings.New
// reports Configured() == false for a nil key and every Seal and Open answers
// ErrNotConfigured, so a value that should never have reached here — load()
// refuses one at startup — becomes a 503 rather than a wrong-length key handed to
// aes.NewCipher, which would panic in a request goroutine.
//
// WHY config's SHAPING RULE IS NOT THIS CALL. internal/config must not import
// internal/settings: AGENTS.md documents config as "env parsing only; a leaf
// package everything may import", and turning a leaf into a dependent of a crypto
// package to share one line of arithmetic would invert a settled dependency
// direction. So config keeps its own shape-only check, and what keeps the two in
// step is a TEST rather than a shared implementation:
// TestConfigAndSettingsAgreeOnEveryMasterKeyShape in internal/config runs both
// rules over one table and fails if they ever disagree about a value.
func decodeMasterKey(value string) []byte {
	key, ok := settings.DecodeMasterKey(value)
	if !ok {
		return nil
	}
	return key
}

// buildNotifyCredentialService builds the per-user notification-credential
// cipher over the SAME configured master key buildSettings uses, or returns nil
// when the settings key is absent or invalid.
//
// IT REUSES THE ONE KEY AND ADDS NO ENVIRONMENT VARIABLE, and that is a
// decision with a name rather than a convenience. The master key is already
// LEVER_SETTINGS_MASTER_KEY, read at boot and validated by config at load time;
// a second variable for the notification domain would be a second spelling of
// one secret, and the two could drift. Sharing the key is what makes key
// rotation a single re-wrap operation (Task 6 runs one walk over the settings
// rows and one over the credential rows), and the two cipher domains are kept
// apart by internal/notifycred's own HKDF salt, info and AAD purpose — not by
// a second key. There is no fifth direct dependency: internal/notifycred is
// stdlib-only, exactly as internal/settings is.
//
// THE NIL CASES ARE THE SAME TWO buildSettings HAS, AND THE ORDER MATTERS FOR
// THE SAME REASON. A nil *notifycred.Service is usable — Configured() reports
// false and every Seal and Open answers notifycred.ErrNotConfigured — so a
// keyless deployment boots and the preferences routes answer 503 rather than
// panicking. Returning nil here (rather than a Service over a nil key) keeps
// the nil a REAL nil, which is what a `svc == nil` check at a call site can
// test; a non-nil Service over an unconfigured key would be a typed-nil-shaped
// trap the website's preferencesViewFor has to defend against.
//
// THE KEY IS DECODED HERE, IN THE COMPOSITION ROOT, AND NOT INSIDE
// internal/notifycred. That is the boundary the plan draws: the store must
// never import the cipher, and the cipher must not own the decode rule either
// — settings.DecodeMasterKey is the one implementation of "what a master key
// is", and a second copy here would be the drift internal/settings's doc
// records the cost of (a value config accepts and a decoder decodes differently
// yields a DIFFERENT but valid 32-byte key, and every credential becomes
// undecryptable). decodeMasterKey above is the thin caller, and this function
// calls it rather than settings.DecodeMasterKey directly so the composition
// root has exactly one decode path.
//
// THE NIL IS NOT LOGGED, for the same reason buildSettings' is not: config.Load
// has already reported the key as [set]/[unset] on the startup line through
// Safe(), and a second line would be the same fact twice. It is also not logged
// when the key IS present, which is the part worth stating: logStartup prints
// the masked map at Info on every boot, and a second line naming the key — even
// as a length or a prefix — would put a fragment of the master key in the
// journal, which is the one leak this feature cannot recover from.
//
// THERE IS NO LOGGER PARAMETER AND NO STORE PARAMETER, for the reasons
// buildSettings' doc gives: nothing below it logs, and the cipher takes only the
// key. The store pairing arrives with the routes (Tasks 4–5), which is where the
// "no database" half of the nil would join this function's "no key" half — the
// same split buildSettingsService makes for the settings cipher.
func buildNotifyCredentialService(cfg *config.Config) *notifycred.Service {
	if !cfg.SettingsConfigured() {
		return nil
	}
	key := decodeMasterKey(cfg.SettingsMasterKey)
	if len(key) == 0 {
		// A value config.Load accepted but that does not decode is a load-time
		// bug, not a keyless deployment: config.validateSettingsMasterKey and
		// settings.DecodeMasterKey are held in step by
		// TestConfigAndSettingsAgreeOnEveryMasterKeyShape, so this branch is
		// unreachable in production. Returning nil rather than handing a
		// wrong-length key to notifycred.New keeps the failure a 503 instead of
		// a cipher that seals under a key nobody can prove.
		return nil
	}
	return notifycred.New(key)
}

// Task 4 wires buildNotifyCredentialService into the preferences routes; until
// that wiring lands there is no caller to keep the compiler from reporting the
// builder as unused. This package-level reference is the pin: it names the
// builder's exact signature (func(*config.Config) *notifycred.Service) so a
// signature change breaks the build here instead of at Task 4's call site, and
// it changes no behavior — Task 4's planned wiring and every public signature
// stay exactly as approved.
var _ func(*config.Config) *notifycred.Service = buildNotifyCredentialService
