package pii

import (
	"slices"
	"testing"
)

func TestCheckCategories(t *testing.T) {
	for _, ok := range [][]string{{"email"}, {"general", "phone"}, {"all"}} {
		if err := builtin.Check(ok); err != nil {
			t.Errorf("CheckCategories(%q) = %v", ok, err)
		}
	}
	for _, bad := range [][]string{{}, {"emial"}, {"email", "credentials"}, {""}, {"all", "typo"}, {"typo", "all"}} {
		if err := builtin.Check(bad); err == nil {
			t.Errorf("CheckCategories(%q) = nil, want an error", bad)
		}
	}
}

func TestJapanesePublicNumberCategories(t *testing.T) {
	tests := map[string][]string{
		"nationalid":    {"JP_EMPLOYMENT_INSURANCE", "JP_MY_NUMBER", "JP_PENSION_NUMBER", "JP_RESIDENCE_CARD", "JP_RESIDENT_CODE"},
		"driverlicense": {"JP_DRIVER_LICENSE"},
		"passport":      {"JP_PASSPORT"},
		"medical":       {"JP_HEALTH_INSURANCE"},
		"bank":          {"IBAN_CODE", "JP_BANK_ACCOUNT"},
	}
	for category, want := range tests {
		got, err := builtin.EntitiesFor([]string{category}, true)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("EntitiesFor(%q) = %v, %v; want %v", category, got, err, want)
		}
		for _, e := range want {
			if c := builtin.CategoryOf(e); c != category {
				t.Errorf("CategoryOf(%q) = %q, want %q", e, c, category)
			}
		}
		// Public numbers are masked by default.
		if !slices.Contains(defaultScanCategories, category) {
			t.Errorf("%q is not in defaultScanCategories", category)
		}
	}
}

// all does not stop the check of the names after it.
func TestEntitiesForChecksEveryName(t *testing.T) {
	for _, cats := range [][]string{{"all", "typo"}, {"typo", "all"}, {"all_and_credentials", "typo"}} {
		if _, err := builtin.EntitiesFor(cats, true); err == nil {
			t.Errorf("EntitiesFor(%q, strict) = nil error", cats)
		}
	}
	got, err := builtin.EntitiesFor([]string{"all", "typo"}, false)
	if err != nil || !slices.Equal(got, builtin.AllEntities()) {
		t.Errorf("EntitiesFor(all, typo, lenient) = %v, %v", got, err)
	}
	if got, err := builtin.EntitiesFor([]string{"email", "all"}, true); err != nil || !slices.Equal(got, builtin.AllEntities()) {
		t.Errorf("EntitiesFor(email, all) = %v, %v", got, err)
	}
}
