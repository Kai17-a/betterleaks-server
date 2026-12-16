package pii

import (
	"errors"
	"fmt"
	"slices"
)

// categories maps the category names of Kong's ai-sanitizer (its anonymize
// setting) to the entity types of the PII service.
var categories = map[string][]string{
	"general":    {"PERSON", "LOCATION", "ORGANIZATION", "POSTAL_CODE"},
	"phone":      {"PHONE_NUMBER"},
	"email":      {"EMAIL_ADDRESS"},
	"creditcard": {"CREDIT_CARD"},
	"crypto":     {"CRYPTO"},
	"date":       {"DATE_TIME"},
	"ip":         {"IP_ADDRESS"},
	"nrp":        {"NRP"},
	"url":        {"URL"},
	"domain":     {"URL"},
	"bank":       {"IBAN_CODE", "JP_BANK_ACCOUNT"},
	"nationalid": {
		"JP_MY_NUMBER", "JP_PENSION_NUMBER", "JP_RESIDENCE_CARD", "JP_RESIDENT_CODE",
		"JP_EMPLOYMENT_INSURANCE",
	},
	"driverlicense": {"JP_DRIVER_LICENSE"},
	"passport":      {"JP_PASSPORT"},
	"medical":       {"JP_HEALTH_INSURANCE"},
}

// Category names that select every entity type.
const (
	categoryAll               = "all"
	categoryAllAndCredentials = "all_and_credentials"
)

const (
	// CredentialsCategory is the ai-pii-service category betterleaks findings
	// belong to.
	CredentialsCategory = "credentials"
	// CredentialEntity is the entity type ai-pii-service reports for
	// credentials.
	CredentialEntity = "PASSWORD"
)

// defaultScanCategories are what POST /v1/scan masks when the request names
// none. Dates, URLs and nationalities are left out: they are rarely personal
// on their own and masking them damages ordinary prompts and code.
var defaultScanCategories = []string{
	"general", "phone", "email", "creditcard", "crypto", "ip", "bank", "nationalid",
	"driverlicense", "passport", "medical",
}

// DefaultScanEntities returns the sorted entity types POST /v1/scan masks
// when the request names no categories.
func DefaultScanEntities() []string {
	out, _ := EntitiesFor(defaultScanCategories, true)
	return out
}

// AllEntities returns every entity type of every category, sorted.
func AllEntities() []string {
	var out []string
	for _, ents := range categories {
		out = append(out, ents...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// EntitiesFor returns the sorted entity types of the named categories.
// Unknown names are an error when strict. Otherwise they are ignored, so that
// a Kong configuration naming credentials, custom or a category the PII
// service has no entities for (ssn, ...) keeps working.
func EntitiesFor(names []string, strict bool) ([]string, error) {
	var out []string
	all := false
	for _, c := range names {
		switch {
		case c == categoryAll || c == categoryAllAndCredentials:
			// Checked to the end: a wrong name after all is still an error.
			all = true
		case categories[c] != nil:
			out = append(out, categories[c]...)
		case strict:
			return nil, fmt.Errorf("unknown PII category %q", c)
		}
	}
	if all {
		return AllEntities(), nil
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// CheckCategories reports whether names is a valid list of the categories a
// server masks.
func CheckCategories(names []string) error {
	if len(names) == 0 {
		return errors.New("no PII categories")
	}
	for _, c := range names {
		if c != categoryAll && categories[c] == nil {
			return fmt.Errorf("unknown PII category %q", c)
		}
	}
	return nil
}

// Limit keeps the entities that are in allowed. A nil allowed allows all.
func Limit(allowed, entities []string) []string {
	if allowed == nil {
		return entities
	}
	return slices.DeleteFunc(entities, func(e string) bool { return !slices.Contains(allowed, e) })
}

// CheckAllowed reports a named category with an entity type outside allowed.
// "all" means every allowed category, and a nil allowed allows all.
func CheckAllowed(allowed, names []string) error {
	if allowed == nil {
		return nil
	}
	for _, c := range names {
		if c == categoryAll || c == categoryAllAndCredentials {
			continue
		}
		for _, e := range categories[c] {
			if !slices.Contains(allowed, e) {
				return fmt.Errorf("PII category %q is not enabled on this server", c)
			}
		}
	}
	return nil
}

// CategoryOf names the category reported for an entity type.
func CategoryOf(entity string) string {
	if entity == "URL" {
		return "url"
	}
	for c, ents := range categories {
		if slices.Contains(ents, entity) {
			return c
		}
	}
	return "general"
}
