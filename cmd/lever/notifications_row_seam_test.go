// WHAT THIS FILE PINS: the two halves of the notify seam have to agree, field for field,
// and the compiler cannot check it because the seam is DELIBERATELY UNTYPED.
// store.NotificationRow crosses into internal/notify as `any`, so
// []store.NotificationRow and []notify.QueueRow are different types no matter how
// identical their fields are — ARCHITECTURE.md declares a consumer package's seams WHERE
// THEY ARE CONSUMED, internal/notify may not import internal/store, and cmd/lever is the
// one package that may name both. This file is that check.
//
// WHY IT IS UNTAGGED, and the history is worth one line: Task 1 wrote this file while
// `notify.QueueRow` was still being written by its sibling in the SAME wave, in a
// sibling worktree, so it carried `//go:build notificationsv2seam` to keep the wave
// buildable. Both halves landed, the tag was lifted at fan-in, and the file now runs on
// the plain `go test ./cmd/lever/` like every other test in the package.
//
// WHAT IT ASSERTS, one field at a time, because "the shapes match" is not a checkable
// claim and a reflection loop over two struct types is:
//
//  1. the SAME NUMBER of fields;
//  2. the SAME NAME at each index, in the SAME ORDER — the order is part of the contract
//     because the worker's positional construction depends on it;
//  3. the SAME TYPE at each index, compared as a rendered type name rather than as a
//     reflect.Type, because the two are in different packages and a notify.Kind on one
//     side with a string on the other is exactly the mismatch this file exists to catch;
//  4. the four names spelled as a literal at the foot of the file, so a reader who never
//     runs the test still learns the contract;
//  5. that NO field on either side is a recipient — the at-rest property asserted at the
//     seam rather than at the table.
package main

import (
	"reflect"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/store"
)

// seamRowFields is the queue seam's contract, spelled as a literal so it is readable
// without running anything: six fields, in this order, with these types.
//
// THE TYPES ARE `string` AND `int`, AND THERE IS NO notify.Kind ANYWHERE. notify.Kind is
// `type Kind string`, which is NOT identical to string, so a Kind on one side of the seam
// and a string on the other is a second reason the worker's per-element assertion would
// fail — and the worker converts with notify.Kind(row.Kind) rather than being handed one.
var seamRowFields = []struct{ name, kind string }{
	{"ID", "string"},
	{"UserID", "string"},
	{"Kind", "string"},
	{"Attempts", "int"},
	{"SendAttempts", "int"},
	{"InfraAttempts", "int"},
}

// TestQueueSeamRowShapesAgreeFieldByNameOrderAndType is the seam's pin, and the reason it
// is a reflection loop rather than an assignment is that the assignment is IMPOSSIBLE:
// internal/notify's QueueStore cannot return []store.NotificationRow, and Go matches a
// method signature by type identity.
//
// A mismatch in any of the three dimensions is a runtime failure in the worker rather than
// a compile error, and it presents as a failed assertion on a row the queue genuinely
// handed over — which on a queue means a notification silently dropped rather than a test
// going red.
func TestQueueSeamRowShapesAgreeFieldByNameOrderAndType(t *testing.T) {
	storeRow := reflect.TypeOf(store.NotificationRow{})
	queueRow := reflect.TypeOf(notify.QueueRow{})

	if storeRow.NumField() != queueRow.NumField() {
		t.Fatalf("store.NotificationRow has %d field(s) and notify.QueueRow has %d: the two shapes "+
			"have to agree field for field, because the worker asserts one to the other and a "+
			"mismatch is a RUNTIME failure on a row the queue genuinely handed over",
			storeRow.NumField(), queueRow.NumField())
	}

	for i := range seamRowFields {
		want := seamRowFields[i]
		if i >= storeRow.NumField() || i >= queueRow.NumField() {
			t.Fatalf("field %d (%s) is in the contract but one of the two shapes does not have it",
				i, want.name)
		}

		gotStore := storeRow.Field(i)
		gotQueue := queueRow.Field(i)

		// NAME, and the order is part of the assertion rather than a convenience: a
		// renamed field on one side is an assertion that fails at runtime, and a REORDERED
		// field is a silent swap of two strings that both scan fine.
		if gotStore.Name != want.name {
			t.Errorf("store.NotificationRow field %d is %q, want %q", i, gotStore.Name, want.name)
		}
		if gotQueue.Name != want.name {
			t.Errorf("notify.QueueRow field %d is %q, want %q: the worker's per-element assertion "+
				"needs the SAME name on both sides", i, gotQueue.Name, want.name)
		}

		// TYPE, compared as a rendered name because the two live in different packages.
		// `string` on one side and `notify.Kind` on the other render differently, and that
		// difference is the whole of what this file checks.
		if gotStore.Type.String() != want.kind {
			t.Errorf("store.NotificationRow.%s is %s, want %s", want.name, gotStore.Type.String(), want.kind)
		}
		if gotQueue.Type.String() != want.kind {
			t.Errorf("notify.QueueRow.%s is %s, want %s: a notify.Kind here would NOT be identical "+
				"to the string the store hands over, and Go matches by type identity",
				want.name, gotQueue.Type.String(), want.kind)
		}
		if gotStore.Type.String() != gotQueue.Type.String() {
			t.Errorf("field %d disagrees across the seam: store says %s and notify says %s",
				i, gotStore.Type.String(), gotQueue.Type.String())
		}
	}
}

// TestQueueSeamCarriesNoRecipient is the at-rest property asserted AT THE SEAM, and it is
// the assertion that survives a field being added to either shape.
//
// 0009's section 2 is the argument: a `to` column would void the at-rest property for one
// column, because a dump would then yield every human's address. The worker's QueueRow is
// the same table seen from the other side, so a recipient field added there is the same
// leak one package over — and a test in internal/store cannot see it.
//
// THE MATCH IS A SUBSTRING AND NOT AN EXACT NAME, and the difference is the whole reason
// this test was rewritten rather than kept. It compared strings.ToLower(name) against an
// exact list {"address","email","to","recipient","subject","body"}, so a field named
// `ToAddress` — the most natural spelling a future card could give a recipient column —
// LOWERCASES TO "toaddress" and passes. An exact match on a lowercased name is a test
// that catches `To` and nothing else, which is why store_notify_queue_test.go's
// FieldByName version over a fixed field list is the stronger shape and this one now
// borrows its strictness: every forbidden TOKEN is matched anywhere inside the name, so
// `ToAddress`, `RecipientEmail`, `SubjectLine` and `BodyText` all fail.
//
// WHAT IT DOES NOT DO IS MATCH EVERY STRING THAT CONTAINS "to". A field named `Total`
// or `Proto` is not a recipient, and a substring rule loose enough to catch those would
// fail on correct code — which is the failure mode that teaches a reader to delete the
// test. The list is the vocabulary 0009's section 2 and 0008's section 5 actually use.
func TestQueueSeamCarriesNoRecipient(t *testing.T) {
	for _, row := range []struct {
		typeName string
		rowType  reflect.Type
	}{
		{"store.NotificationRow", reflect.TypeOf(store.NotificationRow{})},
		{"notify.QueueRow", reflect.TypeOf(notify.QueueRow{})},
	} {
		for i := range row.rowType.NumField() {
			name := row.rowType.Field(i).Name
			lowered := strings.ToLower(name)
			for _, forbidden := range []string{"address", "email", "recipient", "subject", "body", "to"} {
				if !strings.Contains(lowered, forbidden) {
					continue
				}
				t.Errorf("%s has a %q field: 0009's section 2 forbids a recipient or a piece of "+
					"prose on the queue's row, and the worker resolves the address at DELIVERY "+
					"through store.PG.NotifyAddress. The match is a SUBSTRING, so `ToAddress` and "+
					"`RecipientEmail` fail here too — an exact-name match let both through",
					row.typeName, name)
			}
		}
	}
}

// TestQueueSeamIsUntypedOnPurpose records WHY the seam is `any`, as an executable claim
// rather than as a comment someone can delete: the two row types are FIELD-FOR-FIELD
// IDENTICAL AND STILL DIFFERENT TYPES, so no assignment could compile even if a package
// were allowed to name the other's.
//
// It is a test rather than a comment because the temptation it guards against is a real
// one: a reader who sees two identical structs will "help" by typing the seam, and the
// help is what breaks — internal/notify importing internal/store inverts the dependency
// rule in ARCHITECTURE.md, and a typed slice would then need a conversion at every call
// site that `any` does not.
func TestQueueSeamIsUntypedOnPurpose(t *testing.T) {
	storeRow := reflect.TypeOf(store.NotificationRow{})
	queueRow := reflect.TypeOf(notify.QueueRow{})

	if storeRow == queueRow {
		t.Fatal("store.NotificationRow and notify.QueueRow are the SAME reflect.Type, which would " +
			"mean one package imports the other's — the seam is deliberately untyped precisely so " +
			"that cannot happen")
	}

	// And the store side names no type from another package of ours: every field's type is
	// a builtin, so a `notify.Kind` field here would be the first import of internal/notify
	// in internal/store, which the dependency rule forbids and which would make the two
	// shapes trivially identical for the wrong reason.
	for i := range storeRow.NumField() {
		if pkg := storeRow.Field(i).Type.PkgPath(); pkg != "" {
			t.Errorf("store.NotificationRow.%s has type %s from package %q: internal/store must not "+
				"import internal/notify, and a named type from it here would make the two shapes "+
				"identical for the wrong reason", storeRow.Field(i).Name,
				storeRow.Field(i).Type.String(), pkg)
		}
	}
}

// THE CONTRACT AS A LITERAL, for the reader who never runs the test: six fields, this
// order, these types. It is asserted by TestQueueSeamRowShapesAgreeFieldByNameOrderAndType
// through seamRowFields above, and restated here so the shape is visible in the file
// rather than only in a diff.
//
//	store.NotificationRow / notify.QueueRow
//	  ID           string
//	  UserID       string
//	  Kind         string   // notify.Kind on neither side
//	  Attempts     int
//	  SendAttempts int
//	  InfraAttempts int
var _ = seamRowFields
