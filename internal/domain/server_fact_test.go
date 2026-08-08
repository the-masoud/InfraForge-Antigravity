package domain

import (
	"strings"
	"testing"
	"time"
)

func TestValidateServerFact(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	valid := ServerFact{
		ServerID: 1, Category: "system", Name: "os", Value: "Ubuntu 24.04",
		ValueType: FactValueString, CollectedAt: now,
	}
	if err := ValidateServerFact(valid); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*ServerFact)
	}{
		{"negative id", func(f *ServerFact) { f.ID = -1 }},
		{"server", func(f *ServerFact) { f.ServerID = 0 }},
		{"category empty", func(f *ServerFact) { f.Category = " " }},
		{"category oversized", func(f *ServerFact) { f.Category = strings.Repeat("c", MaxFactCategoryLength+1) }},
		{"name empty", func(f *ServerFact) { f.Name = "" }},
		{"name oversized", func(f *ServerFact) { f.Name = strings.Repeat("n", MaxFactNameLength+1) }},
		{"type", func(f *ServerFact) { f.ValueType = "binary" }},
		{"value empty", func(f *ServerFact) { f.Value = "\t" }},
		{"value oversized", func(f *ServerFact) { f.Value = strings.Repeat("v", MaxFactValueLength+1) }},
		{"version oversized", func(f *ServerFact) { f.Version = strings.Repeat("v", MaxFactVersionLength+1) }},
		{"source oversized", func(f *ServerFact) { f.Source = strings.Repeat("s", MaxFactSourceLength+1) }},
		{"metadata oversized", func(f *ServerFact) { f.Metadata = strings.Repeat("m", MaxFactMetadataLength+1) }},
		{"metadata invalid", func(f *ServerFact) { f.Metadata = "{" }},
		{"collected", func(f *ServerFact) { f.CollectedAt = time.Time{} }},
		{"partial timestamps", func(f *ServerFact) { f.CreatedAt = now }},
		{"timestamp order", func(f *ServerFact) { f.CreatedAt = now; f.UpdatedAt = now.Add(-time.Second) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fact := valid
			test.mutate(&fact)
			if err := ValidateServerFact(fact); err == nil {
				t.Fatalf("invalid fact accepted: %+v", fact)
			}
		})
	}
}

func TestValidateServerFactTypedValues(t *testing.T) {
	now := time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name      string
		valueType FactValueType
		value     string
		valid     bool
	}{
		{"string", FactValueString, "Ubuntu", true},
		{"number", FactValueNumber, "8", true},
		{"decimal", FactValueNumber, "12.5", true},
		{"number invalid", FactValueNumber, "many", false},
		{"number non-finite", FactValueNumber, "NaN", false},
		{"boolean true", FactValueBoolean, "true", true},
		{"boolean false", FactValueBoolean, "false", true},
		{"boolean noncanonical", FactValueBoolean, "TRUE", false},
		{"json object", FactValueJSON, `{"runtime":"docker"}`, true},
		{"json invalid", FactValueJSON, `{`, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fact := ServerFact{ServerID: 1, Category: "hardware", Name: "value", Value: test.value,
				ValueType: test.valueType, CollectedAt: now}
			err := ValidateServerFact(fact)
			if test.valid && err != nil {
				t.Fatal(err)
			}
			if !test.valid && err == nil {
				t.Fatal("invalid typed value accepted")
			}
		})
	}
}
