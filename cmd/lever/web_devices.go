// The devices page's seam: *store.PG seen as web.DeviceLister, with the row
// mapping that makes it hold.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT AN APPEND TO web.go. web.go was 532 lines
// before the remote-control card and the card had to add a pin, a header note and
// the wiring for the website's presence reader — three edits that could not fit
// under AGENTS.md's 600-line tripwire without a split. This is the SECOND split of
// this file and it took the SAME seam the first one did: web.go's own "--- the five
// adapters" marker, which is why the marker below still reads "the five adapters"
// and why the two adapters that moved out (settingsAdapter, and now this one) each
// kept their compile-time pin beside the three that stayed. settingsAdapter went in
// the users-email card; this one goes with the control card, and the reason both
// moved is the same: one subject per file, named for its subject.
//
// WHAT MOVES AND WHAT DOES NOT. The TYPE and its two methods, unchanged and with
// every word of their docs. Nothing about the mapping is re-decided here, and
// web_devices_test.go's TestDeviceListAdapterIsNotStructural still pins the premise it
// exists for — the store's row type is not the website's view type, so the mapping
// cannot be structural.
//
// WHY THE ADAPTER IS IN cmd/lever AT ALL. internal/web may import only
// internal/config and internal/oidc, so it cannot name *store.PG. cmd/lever is the
// only package that may name both, which makes it the only place the translation can
// live.

package main

import (
	"context"
	"fmt"

	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// deviceListAdapter is *store.PG seen as web.DeviceLister, with the row mapping
// that makes the seam hold.
//
// THE METHOD NAMES MATCH AND THAT IS EXACTLY WHY THIS ADAPTER EXISTS.
// store.DevicesForUser returns []store.DeviceRow while web.DeviceLister wants
// []web.Device: same four fields, DIFFERENT TYPES, so Go will not accept *store.PG
// structurally — internal/web's own doc comment records the check, and
// web_devices_test.go asserts it. The mapping is four field copies and nothing else, and
// it belongs here because internal/web may not import internal/store to make the
// types line up.
type deviceListAdapter struct {
	// pg is the store the two methods are forwarded to. A concrete *store.PG for
	// the reason minterAdapter's is.
	pg *store.PG
}

// DevicesForUser returns the devices owned by userID, newest first, mapped from
// the store's rows onto the website's view type.
//
// Revoked devices are INCLUDED, which is the store's contract rather than this
// adapter's: an owner's list is where a retired machine is meant to appear, and
// quietly dropping the one row an owner most wants to see retired would be a
// worse answer than showing it.
func (a deviceListAdapter) DevicesForUser(ctx context.Context, userID string) ([]web.Device, error) {
	rows, err := a.pg.DevicesForUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("lever: list devices for user: %w", err)
	}
	devices := make([]web.Device, 0, len(rows))
	for _, row := range rows {
		devices = append(devices, web.Device{
			ID:         row.ID,
			Name:       row.Name,
			CreatedAt:  row.CreatedAt,
			LastUsedAt: row.LastUsedAt,
		})
	}
	return devices, nil
}

// RevokeOwnedDevice forwards the revocation untouched.
//
// No mapping is needed and none is wanted: the ownership predicate is in the
// store's SQL, and "not yours" and "already revoked" are ONE answer there. A
// second policy here would be a second thing to keep in step for no benefit.
func (a deviceListAdapter) RevokeOwnedDevice(ctx context.Context, userID, deviceID string) error {
	return a.pg.RevokeOwnedDevice(ctx, userID, deviceID)
}
