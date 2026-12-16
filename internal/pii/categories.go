package pii

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// builtinCategories maps the category names of Kong's ai-sanitizer (its
// anonymize setting) to the entity types of the PII service.
var builtinCategories = map[string][]string{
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
	// CustomCategory is the category of custom entity types that name none;
	// Kong's ai-sanitizer has it for custom patterns.
	CustomCategory = "custom"
)

// defaultScanCategories are what POST /v1/scan masks when the request names
// none. Dates, URLs and nationalities are left out: they are rarely personal
// on their own and masking them damages ordinary prompts and code.
var defaultScanCategories = []string{
	"general", "phone", "email", "creditcard", "crypto", "ip", "bank", "nationalid",
	"driverlicense", "passport", "medical",
}

// Categories names groups of entity types that requests select. The zero
// value is not usable; start from BuiltinCategories.
type Categories struct {
	byName map[string][]string
	// custom maps a custom entity type to its category.
	custom map[string]string
}

var builtin = &Categories{byName: builtinCategories}

// BuiltinCategories returns the categories of the PII service's built-in
// entity types.
func BuiltinCategories() *Categories { return builtin }

// WithCustom returns c with the custom entity types added to their
// categories, new or existing. c is left unchanged. An entity type c already
// has is an error: each type belongs to one category.
func (c *Categories) WithCustom(custom []CustomEntity) (*Categories, error) {
	// CredentialEntity is how credentials are reported; a custom type of
	// that name would be reported as credentials.
	known := append(c.AllEntities(), CredentialEntity)
	out := &Categories{byName: maps.Clone(c.byName), custom: maps.Clone(c.custom)}
	if out.custom == nil {
		out.custom = make(map[string]string)
	}
	for _, ce := range custom {
		if slices.Contains(known, ce.Entity) {
			return nil, fmt.Errorf("custom PII entity %s is built in or defined twice", ce.Entity)
		}
		known = append(known, ce.Entity)
		out.byName[ce.Category] = append(slices.Clone(out.byName[ce.Category]), ce.Entity)
		out.custom[ce.Entity] = ce.Category
	}
	return out, nil
}

// DefaultScanEntities returns the sorted entity types POST /v1/scan masks
// when the request names no categories.
func (c *Categories) DefaultScanEntities() []string {
	var names []string
	for _, n := range defaultScanCategories {
		if c.byName[n] != nil {
			names = append(names, n)
		}
	}
	out, _ := c.EntitiesFor(names, false)
	return out
}

// AllEntities returns every entity type of every category, sorted.
func (c *Categories) AllEntities() []string {
	var out []string
	for _, ents := range c.byName {
		out = append(out, ents...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// EntitiesFor returns the sorted entity types of the named categories.
// Unknown names are an error when strict. Otherwise they are ignored, so that
// a Kong configuration naming credentials, custom or a category the PII
// service has no entities for (ssn, ...) keeps working.
func (c *Categories) EntitiesFor(names []string, strict bool) ([]string, error) {
	var out []string
	all := false
	for _, n := range names {
		switch {
		case n == categoryAll || n == categoryAllAndCredentials:
			// Checked to the end: a wrong name after all is still an error.
			all = true
		case c.byName[n] != nil:
			out = append(out, c.byName[n]...)
		case strict:
			return nil, fmt.Errorf("unknown PII category %q", n)
		}
	}
	if all {
		return c.AllEntities(), nil
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Check reports whether names is a valid list of the categories a server
// masks.
func (c *Categories) Check(names []string) error {
	if len(names) == 0 {
		return errors.New("no PII categories")
	}
	for _, n := range names {
		if n != categoryAll && c.byName[n] == nil {
			return fmt.Errorf("unknown PII category %q", n)
		}
	}
	return nil
}

// CheckAllowed reports a named category with an entity type outside allowed.
// "all" means every allowed category, and a nil allowed allows all.
func (c *Categories) CheckAllowed(allowed, names []string) error {
	if allowed == nil {
		return nil
	}
	for _, n := range names {
		if n == categoryAll || n == categoryAllAndCredentials {
			continue
		}
		for _, e := range c.byName[n] {
			if !slices.Contains(allowed, e) {
				return fmt.Errorf("PII category %q is not enabled on this server", n)
			}
		}
	}
	return nil
}

// CategoryOf names the category reported for an entity type.
func (c *Categories) CategoryOf(entity string) string {
	if cat, ok := c.custom[entity]; ok {
		return cat
	}
	if entity == "URL" {
		return "url"
	}
	for cat, ents := range builtinCategories {
		if slices.Contains(ents, entity) {
			return cat
		}
	}
	return "general"
}

// Limit keeps the entities that are in allowed. A nil allowed allows all.
func Limit(allowed, entities []string) []string {
	if allowed == nil {
		return entities
	}
	return slices.DeleteFunc(entities, func(e string) bool { return !slices.Contains(allowed, e) })
}
