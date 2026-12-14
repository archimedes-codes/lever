// The settings seam's adapter: *store.PG plus the at-rest cipher, seen as
// web.SettingsReader.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO web.go. web.go crossed
// AGENTS.md's 600-line tripwire in the commit that widened the users seam for
// users.email (ADR 0008), and the rule for a file about to be grown is a split in
// the SAME commit rather than a follow-up card. This is that split, and the seam
// it splits along is the one web.go's own section marker already named —
// "--- the five adapters" — so no new boundary is invented to make a number work.
//
// WHY THE SEAM IS HERE AND THE SPLIT IS AT THE ADAPTER. internal/web may import
// only internal/config and internal/oidc, so it cannot name *store.PG or
// settings.Service — the two halves behind its SettingsReader seam. cmd/lever is
// the only package that may name both, which makes it the only place the
// translation can live; this file is that translation, and web.go keeps the other
// four adapters and every builder.
//
// IT IS THE FIRST ADAPTER WHOSE TWO HALVES LIVE IN DIFFERENT PACKAGES, which is
// why it reads as more than a mapping: store.ReadUserSettings supplies the row and
// settings.Service.Open supplies the proof the sealed value decrypts, and neither
// alone is enough. The argument for that shape, and for why the plaintext is
// dropped rather than returned, is on settingsAdapter below rather than here.

package main

import (
	"context"
	"fmt"

	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// settingsAdapter is *store.PG plus the at-rest cipher seen as web.SettingsReader.
//
// IT IS THE FOURTH ADAPTER AND THE FIRST WHOSE TWO HALVES LIVE IN DIFFERENT
// PACKAGES. web.SettingsReader needs a document's metadata, and the two halves of
// that are store.ReadUserSettings (the row) and settings.Service.Open (the proof
// the sealed value decrypts). Neither alone is enough and neither is the website's
// to import, so cmd/lever holds both — the same reason deviceListAdapter and
// provisionerAdapter exist.
//
// THE METADATA IS ALL THAT COMES BACK, AND THE OPEN IS A PROOF RATHER THAN A READ.
// SettingsStatus has no field a document could live in, so the plaintext this
// adapter obtains is dropped: it is opened to prove the row is intact, and the
// value is then discarded rather than returned, logged or rendered. That is the
// one place a document touches this package's edge, and it is worth stating
// because the alternative — handing the plaintext up, the way
// server.SettingsService.Get does — would put user JSON one careless template away
// from a page.
//
// AN UNDECRYPTABLE ROW IS AN ERROR, NOT AN EMPTY PAGE. settings.ErrUndecryptable
// means the value was written under a different key or is corrupt, which is a
// server-side fact: the handler logs it and answers 500. Answering "never synced"
// for it would tell the human their settings are gone when they are only
// unreadable, and a reset offered against such a row would destroy the one copy
// that a key change might still have made readable.
type settingsAdapter struct {
	// pg is the store the row is read from and deleted by. A concrete *store.PG
	// for the reason deviceListAdapter's is: the three settings statements live
	// on *store.PG rather than on the four-method store.Store interface.
	pg *store.PG
	// cipher opens the sealed value, and the OPEN IS THE ONLY REASON IT IS HERE:
	// the store cannot tell a sealed document from arbitrary JSON, and a row that
	// cannot be opened is a server-side fact worth hearing about rather than
	// rendering as if it were fine. Non-nil whenever the adapter is built, because
	// settingsViewFor returns nil when either half is missing.
	cipher *settings.Service
}

// SettingsStatusFor returns userID's synced-settings METADATA — never the document.
//
// THE OPEN IS THE LOAD-BEARING LINE AND THE DISCARD IS ITS OTHER HALF: the
// plaintext is proved to decrypt and then dropped — not returned, not logged, not
// rendered, not measured. "Dropped" MEANS UNREACHABLE, NOT ERASED, and the word
// is not doing quiet work here: Go keeps a slice on the stack until it goes out
// of scope, there is no memclr on this path, and AES-GCM over a few hundred bytes
// is not a value worth a memory-clearing pass. web.SettingsStatus has no field a
// document could live in, so the guarantee that matters is the TYPE-LEVEL one —
// the only way one reaches a page is a future edit that returns it, and
// internal/web's TestSettingsPageNeverRendersTheDocument is the assertion that
// fails when that happens.
//
// The errors are returned as they come, wrapped with context and carrying no
// document: a store failure and settings.ErrUndecryptable are both server-side
// facts the handler answers 500 for, and neither is a client fact.
func (a settingsAdapter) SettingsStatusFor(ctx context.Context, userID string) (web.SettingsStatus, error) {
	view, found, err := a.pg.ReadUserSettings(ctx, userID)
	if err != nil {
		return web.SettingsStatus{}, fmt.Errorf("lever: read settings status: %w", err)
	}
	if !found {
		// No row is the state a first push arrives in, not a failure — the same
		// answer store.ReadUserSettings gives with found == false, and the reason
		// the page has an empty state rather than a 500.
		return web.SettingsStatus{}, nil
	}

	// The proof: open the value so a corrupt or re-keyed row is heard about
	// rather than rendered as if it were fine. The plaintext is DISCARDED below —
	// nothing between here and the return holds it, and the blank assignment is a
	// statement a reader can see rather than an assumption about the compiler.
	//
	// err SHADOWS the outer one, deliberately and inside the same function: the
	// outer err is store.ReadUserSettings' and has already been handled, so what
	// this branch reports is the OPEN's failure and nothing else. A reader who
	// wonders whether the store error can surface here can see that it cannot.
	plaintext, err := a.cipher.Open(ctx, userID, view.Document)
	if err != nil {
		// view.Document is deliberately NOT named in the wrap: the value is the
		// one thing this feature exists to keep out of an error's text.
		return web.SettingsStatus{}, fmt.Errorf("lever: open settings document: %w", err)
	}
	// The document is proved and dropped: plaintext goes out of scope at the end
	// of this block and is never returned, logged, rendered or measured, because
	// web.SettingsStatus has no field for it. That is why this line is the last
	// place a document exists on this route. (Deliberately NOT `plaintext = nil`:
	// Go rejects a self-assignment of an unused variable as "declared and not
	// used", so the blank assignment a reader could see is the _ blank
	// identifier below, which the compiler accepts and which still says the
	// value is dropped rather than carried.)
	_ = plaintext

	return web.SettingsStatus{
		HasSettings: true,
		Version:     view.Version,
		UpdatedAt:   view.UpdatedAt,
	}, nil
}

// ResetSettings deletes userID's row and forwards the store's answer untouched.
//
// No mapping is needed and none is wanted: the ownership predicate is in the
// store's SQL (`WHERE user_id = $1`, no second predicate), and "there was nothing
// to delete" is nil there — so the enumeration defence the handler relies on is
// the store's contract rather than a second policy here.
func (a settingsAdapter) ResetSettings(ctx context.Context, userID string) error {
	if err := a.pg.DeleteUserSettings(ctx, userID); err != nil {
		return fmt.Errorf("lever: reset settings: %w", err)
	}
	return nil
}

// Compile-time pin: this adapter really is web.SettingsReader, so a signature
// change on either side fails HERE, at the composition root, rather than silently
// at the seam. web.go holds the same pin for the other four; they stay together
// there because that list is about the adapters as a set and this one is about the
// one that moved.
var _ web.SettingsReader = settingsAdapter{}
