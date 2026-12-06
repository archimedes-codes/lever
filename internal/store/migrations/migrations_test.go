package migrations

import (
	"errors"
	"strings"
	"testing"
)

// The tests in this file need no database. The ones that do live in
// runner_integration_test.go behind the `integration` build tag.

func TestNamesAreEmbeddedAndOrdered(t *testing.T) {
	names, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}
	if len(names) == 0 {
		t.Fatal("Names() found no migrations, want at least the baseline")
	}
	if names[0] != "0001_init.sql" {
		t.Errorf("first migration = %q, want 0001_init.sql", names[0])
	}

	for _, name := range names {
		if !migrationName.MatchString(name) {
			t.Errorf("migration %q does not match the required NNNN_name.sql pattern", name)
		}
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Fatalf("Names() is not in ascending order: %v", names)
		}
	}
}

func TestAllCarriesSQL(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatalf("All() returned an error: %v", err)
	}
	if len(all) == 0 {
		t.Fatal("All() returned no migrations")
	}
	for _, m := range all {
		if strings.TrimSpace(m.SQL) == "" {
			t.Errorf("migration %s has empty SQL", m.Name)
		}
	}
}

func TestReadRejectsUnknownOrMalformedNames(t *testing.T) {
	tests := []struct {
		name string
		file string
	}{
		{"not embedded", "9999_nope.sql"},
		{"no sequence", "init.sql"},
		{"two digit sequence", "1_init.sql"},
		{"uppercase name", "0001_Init.sql"},
		{"wrong extension", "0001_init.txt"},
		{"path escape", "../0001_init.sql"},
		{"empty", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Read(tc.file); err == nil {
				t.Errorf("Read(%q) returned no error, want one", tc.file)
			}
		})
	}
}

func TestReadBaseline(t *testing.T) {
	sql, err := Read("0001_init.sql")
	if err != nil {
		t.Fatalf("Read() returned an error: %v", err)
	}

	// The baseline creates the concepts pairing needs and nothing more. If one
	// of these disappears, the pairing card's first query fails at runtime.
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS devices",
		"CREATE TABLE IF NOT EXISTS pairing_codes",
		"CREATE TABLE IF NOT EXISTS schema_migrations",
		"token_hash",
		"revoked_at",
		"expires_at",
		"consumed_at",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("baseline migration is missing %q", want)
		}
	}

	// Schema only: no seeded rows, no feature behaviour smuggled in.
	lower := strings.ToLower(sql)
	for _, unwanted := range []string{"insert into devices", "insert into pairing_codes", "drop table"} {
		if strings.Contains(lower, unwanted) {
			t.Errorf("baseline migration contains %q, want schema only", unwanted)
		}
	}
}

func TestPending(t *testing.T) {
	full := []string{"0001_init.sql", "0002_devices.sql", "0003_notify.sql"}

	tests := []struct {
		name    string
		all     []string
		applied []string
		want    []string
	}{
		{"nothing applied yet", full, nil, full},
		{"first applied", full, []string{"0001_init.sql"}, []string{"0002_devices.sql", "0003_notify.sql"}},
		{"all applied", full, full, nil},
		{"applied out of order", full, []string{"0003_notify.sql", "0001_init.sql"}, []string{"0002_devices.sql"}},
		{"unknown applied name is ignored", full, []string{"9999_ghost.sql"}, full},
		{"no migrations at all", nil, nil, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Pending(tc.all, tc.applied)
			if len(got) != len(tc.want) {
				t.Fatalf("Pending(%v, %v) = %v, want %v", tc.all, tc.applied, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("Pending(%v, %v) = %v, want %v", tc.all, tc.applied, got, tc.want)
				}
			}
			for i := 1; i < len(got); i++ {
				if got[i-1] >= got[i] {
					t.Errorf("Pending() is not filename-ordered: %v", got)
				}
			}
		})
	}
}

func TestPendingIsIdempotent(t *testing.T) {
	// Up runs on every boot, so a second Pending with the first run's output
	// folded into applied must be empty. This is the property that makes
	// "run migrations at startup" safe.
	all, err := Names()
	if err != nil {
		t.Fatalf("Names() returned an error: %v", err)
	}

	first := Pending(all, nil)
	if len(first) == 0 {
		t.Fatal("Pending() with nothing applied returned nothing, want every migration")
	}

	second := Pending(all, append([]string{}, first...))
	if len(second) != 0 {
		t.Errorf("Pending() after applying everything = %v, want empty", second)
	}
}

func TestDownIsExplicitlyUnsupported(t *testing.T) {
	// The runner must refuse rather than pretend: a silently successful
	// "migrate-down" would be worse than an error, because an operator would
	// believe the schema had reverted.
	if err := Down(t.Context(), nil); err == nil {
		t.Fatal("Down() returned nil, want DownUnsupported")
	} else if !errors.Is(err, DownUnsupported) {
		t.Errorf("Down() = %v, want DownUnsupported", err)
	}
	if !strings.Contains(DownUnsupported.Error(), "ARCHITECTURE.md") {
		t.Errorf("DownUnsupported = %q, want it to point at the documentation", DownUnsupported)
	}
}

func TestStatusString(t *testing.T) {
	s := Status{Applied: []string{"0001_init.sql"}, Pending: []string{"0002_x.sql", "0003_y.sql"}}
	got := s.String()
	for _, want := range []string{"1 applied", "2 pending", "0002_x.sql", "0003_y.sql"} {
		if !strings.Contains(got, want) {
			t.Errorf("Status.String() = %q, want it to contain %q", got, want)
		}
	}

	empty := Status{}.String()
	if !strings.Contains(empty, "0 applied") || !strings.Contains(empty, "0 pending") {
		t.Errorf("empty Status.String() = %q, want zero counts", empty)
	}
}

func TestMigrationNamePattern(t *testing.T) {
	tests := []struct {
		name string
		file string
		want bool
	}{
		{"baseline", "0001_init.sql", true},
		{"users and owner columns", "0002_users_and_owner.sql", true},
		{"later", "0042_settings_sync.sql", true},
		{"digits in name", "0003_add_idx2.sql", true},
		{"too short", "1_init.sql", false},
		{"no underscore", "0001init.sql", false},
		{"uppercase", "0001_INIT.sql", false},
		{"hyphen", "0001_init-x.sql", false},
		{"go file", "runner.go", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := migrationName.MatchString(tc.file); got != tc.want {
				t.Errorf("migrationName.MatchString(%q) = %v, want %v", tc.file, got, tc.want)
			}
		})
	}
}
