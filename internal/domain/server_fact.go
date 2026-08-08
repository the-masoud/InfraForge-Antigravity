package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

type FactValueType string

const (
	FactValueString  FactValueType = "string"
	FactValueNumber  FactValueType = "number"
	FactValueBoolean FactValueType = "boolean"
	FactValueJSON    FactValueType = "json"

	MaxFactCategoryLength = 64
	MaxFactNameLength     = 128
	MaxFactValueLength    = 64 * 1024
	MaxFactVersionLength  = 256
	MaxFactSourceLength   = 128
	MaxFactMetadataLength = 16 * 1024
)

type ServerFact struct {
	ID          int64         `json:"id"`
	ServerID    int64         `json:"serverId"`
	Category    string        `json:"category"`
	Name        string        `json:"name"`
	Value       string        `json:"value"`
	ValueType   FactValueType `json:"valueType"`
	Version     string        `json:"version,omitempty"`
	Source      string        `json:"source,omitempty"`
	Metadata    string        `json:"metadata,omitempty"`
	CollectedAt time.Time     `json:"collectedAt"`
	CreatedAt   time.Time     `json:"createdAt"`
	UpdatedAt   time.Time     `json:"updatedAt"`
}

func ValidFactValueType(value FactValueType) bool {
	switch value {
	case FactValueString, FactValueNumber, FactValueBoolean, FactValueJSON:
		return true
	default:
		return false
	}
}

func ValidateServerFact(fact ServerFact) error {
	if fact.ID < 0 {
		return errors.New("server fact id cannot be negative")
	}
	if fact.ServerID < 1 {
		return errors.New("server fact requires a valid server_id")
	}
	category := strings.TrimSpace(fact.Category)
	name := strings.TrimSpace(fact.Name)
	if category == "" || len(category) > MaxFactCategoryLength {
		return fmt.Errorf("server fact category must contain 1 to %d characters", MaxFactCategoryLength)
	}
	if name == "" || len(name) > MaxFactNameLength {
		return fmt.Errorf("server fact name must contain 1 to %d characters", MaxFactNameLength)
	}
	if !ValidFactValueType(fact.ValueType) {
		return fmt.Errorf("server fact value type %q is invalid", fact.ValueType)
	}
	if strings.TrimSpace(fact.Value) == "" || len(fact.Value) > MaxFactValueLength {
		return fmt.Errorf("server fact value must contain 1 to %d characters", MaxFactValueLength)
	}
	if len(fact.Version) > MaxFactVersionLength {
		return fmt.Errorf("server fact version exceeds %d characters", MaxFactVersionLength)
	}
	if len(fact.Source) > MaxFactSourceLength {
		return fmt.Errorf("server fact source exceeds %d characters", MaxFactSourceLength)
	}
	if len(fact.Metadata) > MaxFactMetadataLength {
		return fmt.Errorf("server fact metadata exceeds %d characters", MaxFactMetadataLength)
	}
	if fact.Metadata != "" && !json.Valid([]byte(fact.Metadata)) {
		return errors.New("server fact metadata must be valid JSON")
	}
	if fact.CollectedAt.IsZero() {
		return errors.New("server fact collected_at is required")
	}
	if fact.CreatedAt.IsZero() != fact.UpdatedAt.IsZero() {
		return errors.New("server fact created_at and updated_at must both be set or both be absent")
	}
	if !fact.CreatedAt.IsZero() && fact.UpdatedAt.Before(fact.CreatedAt) {
		return errors.New("server fact updated_at cannot precede created_at")
	}

	switch fact.ValueType {
	case FactValueNumber:
		value, err := strconv.ParseFloat(strings.TrimSpace(fact.Value), 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return errors.New("server fact number value must be finite")
		}
	case FactValueBoolean:
		if fact.Value != "true" && fact.Value != "false" {
			return errors.New("server fact boolean value must be true or false")
		}
	case FactValueJSON:
		if !json.Valid([]byte(fact.Value)) {
			return errors.New("server fact JSON value is invalid")
		}
	}
	return nil
}
