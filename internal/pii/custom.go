package pii

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// CustomEntity is an entity type added to the PII service by its custom
// recognizer file, and the category requests select it with.
type CustomEntity struct {
	Entity   string
	Category string
}

var (
	entityName   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	categoryName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// customFile is the custom recognizer file the PII service reads
// (presidio/pii_service/custom.py). Its regexes use Python's syntax and are
// checked by the service; only their presence is checked here.
type customFile struct {
	Recognizers []struct {
		Entity   string   `yaml:"entity"`
		Category *string  `yaml:"category"`
		Context  []string `yaml:"context"`
		Patterns []struct {
			Name  string   `yaml:"name"`
			Regex string   `yaml:"regex"`
			Score *float64 `yaml:"score"`
		} `yaml:"patterns"`
	} `yaml:"recognizers"`
}

// LoadCustomEntities reads the entity types and categories of the PII
// service's custom recognizer file at path. An unreadable or invalid file is
// an error naming it.
func LoadCustomEntities(path string) ([]CustomEntity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("load PII config %s: %w", path, err)
	}
	out, err := parseCustom(data)
	if err != nil {
		return nil, fmt.Errorf("load PII config %s: %w", path, err)
	}
	return out, nil
}

func parseCustom(data []byte) ([]CustomEntity, error) {
	var f customFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(f.Recognizers) == 0 {
		return nil, errors.New("recognizers: must be a non-empty list")
	}

	out := make([]CustomEntity, 0, len(f.Recognizers))
	seen := make(map[string]bool)
	for i, r := range f.Recognizers {
		where := fmt.Sprintf("recognizers[%d]", i)
		if !entityName.MatchString(r.Entity) {
			return nil, fmt.Errorf("%s.entity: must be upper case letters, digits and _ (e.g. EMPLOYEE_ID)", where)
		}
		if r.Entity == CredentialEntity {
			return nil, fmt.Errorf("%s.entity: %s is reserved for credentials", where, r.Entity)
		}
		if seen[r.Entity] {
			return nil, fmt.Errorf("%s.entity: %s is defined twice", where, r.Entity)
		}
		seen[r.Entity] = true

		category := CustomCategory
		if r.Category != nil {
			category = *r.Category
		}
		if !categoryName.MatchString(category) || category == categoryAll ||
			category == categoryAllAndCredentials || category == CredentialsCategory {
			return nil, fmt.Errorf("%s.category: must be lower case letters, digits and _, and not all, all_and_credentials or credentials", where)
		}

		if len(r.Patterns) == 0 {
			return nil, fmt.Errorf("%s.patterns: must be a non-empty list", where)
		}
		for j, p := range r.Patterns {
			if p.Regex == "" {
				return nil, fmt.Errorf("%s.patterns[%d].regex: must be a non-empty string", where, j)
			}
			if p.Score == nil || !(*p.Score > 0 && *p.Score <= 1) {
				return nil, fmt.Errorf("%s.patterns[%d].score: must be a number greater than 0 and at most 1", where, j)
			}
		}
		out = append(out, CustomEntity{Entity: r.Entity, Category: category})
	}
	return out, nil
}
