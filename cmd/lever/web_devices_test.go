// The device list adapter test: the seam deviceListAdapter in web_devices.go
// makes checkable. cmd/lever is the composition root that can name both
// internal/web's seam and internal/store's row type, which is exactly why the
// adapter lives here.

package main

import (
	"testing"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestDeviceListAdapterIsNotStructuralIsTheClaimInternalWeb'sOwnDocComment
// records and this test makes checkable: *store.PG has a DevicesForUser and a
// RevokeOwnedDevice whose names match web.DeviceLister's exactly, but the store
// returns []store.DeviceRow while the interface wants []web.Device. Same fields,
// different types, so Go will not accept it and the mapping is an adapter that
// can only live where both names are visible.
func TestDeviceListAdapterIsNotStructural(t *testing.T) {
	var candidate any = (*store.PG)(nil)
	if _, ok := candidate.(web.DeviceLister); ok {
		t.Error("*store.PG satisfies web.DeviceLister structurally: the row-mapping " +
			"adapter is now redundant and should be deleted rather than kept")
	}
	if _, ok := candidate.(auth.DeviceReader); !ok {
		t.Error("*store.PG stopped satisfying auth.DeviceReader: the /v1/devices routes " +
			"and this test's premise have both changed")
	}
}
