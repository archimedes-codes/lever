package presence

import (
	"bytes"
	"testing"
)

func TestTLSSPKIPinIsDefensivelyCopiedOnBeatLiveAndLiveFor(t *testing.T) {
	now := testNow
	m := New()
	input := bytes.Repeat([]byte{0x5a}, TLSSPKIPinSize)
	lan := []string{"192.168.1.10:8080"}

	if _, err := m.Beat(t.Context(), "dev_pin", "usr_1", "pinned", "offline", input, lan, now, defaultTTL); err != nil {
		t.Fatalf("Beat returned an error: %v", err)
	}
	input[0] = 0
	lan[0] = "mutated-after-beat"

	lease, live, err := m.LiveFor(t.Context(), "dev_pin", now)
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the pinned lease is not live")
	}
	if !bytes.Equal(lease.TLSSPKIPin, bytes.Repeat([]byte{0x5a}, TLSSPKIPinSize)) {
		t.Errorf("the registry pin changed when the beat caller mutated its input: %x", lease.TLSSPKIPin)
	}
	if len(lease.LANAddrs) != 1 || lease.LANAddrs[0] != "192.168.1.10:8080" {
		t.Errorf("the registry LAN hints changed when the beat caller mutated its input: %v", lease.LANAddrs)
	}

	lease.TLSSPKIPin[0] = 0
	lease.LANAddrs[0] = "mutated-by-live-for"
	fresh, live, err := m.LiveFor(t.Context(), "dev_pin", now)
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live || fresh.TLSSPKIPin[0] != 0x5a || fresh.LANAddrs[0] != "192.168.1.10:8080" {
		t.Errorf("LiveFor exposed registry state through its returned lease: pin=%x lan=%v", fresh.TLSSPKIPin, fresh.LANAddrs)
	}

	listed, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live returned an error: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("Live returned %d leases, want 1", len(listed))
	}
	listed[0].TLSSPKIPin[0] = 0
	listed[0].LANAddrs[0] = "mutated-by-live"
	again, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live returned an error: %v", err)
	}
	if again[0].TLSSPKIPin[0] != 0x5a || again[0].LANAddrs[0] != "192.168.1.10:8080" {
		t.Errorf("Live exposed registry state through its returned lease: pin=%x lan=%v", again[0].TLSSPKIPin, again[0].LANAddrs)
	}
}

func TestBeatWithoutTLSSPKIPinStoresNoPin(t *testing.T) {
	m := New()
	now := testNow
	if _, err := m.Beat(t.Context(), "dev_old", "usr_1", "old client", "offline", nil, nil, now, defaultTTL); err != nil {
		t.Fatalf("Beat returned an error: %v", err)
	}
	lease, live, err := m.LiveFor(t.Context(), "dev_old", now)
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live || lease.TLSSPKIPin != nil {
		t.Errorf("an old beat produced live=%v pin=%v, want live with a nil pin", live, lease.TLSSPKIPin)
	}
}
