package systemd

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/infraforge/infraforge/internal/inventory"
)

const MaxMetadataTokenBytes = 128

type parsedItem struct {
	item      inventory.Item
	state     string
	preset    string
	hasPreset bool
}

func parseServiceUnitFiles(ctx context.Context, payload []byte, maxRecords int) ([]inventory.Item, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("%w: output is not valid UTF-8", ErrMalformed)
	}
	for _, character := range string(payload) {
		if unicode.IsControl(character) && character != '\n' && character != '\r' && character != '\t' {
			return nil, fmt.Errorf("%w: output contains a control character", ErrMalformed)
		}
	}

	lines := bytes.Split(payload, []byte{'\n'})
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 || len(lines) > maxRecords {
		return nil, fmt.Errorf("%w: record count must be between 1 and %d for non-empty output", ErrMalformed, maxRecords)
	}
	byIdentity := make(map[string]parsedItem, len(lines))
	endsWithLF := payload[len(payload)-1] == '\n'
	for index, rawLine := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		terminatedByLF := index < len(lines)-1 || endsWithLF
		if terminatedByLF && len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\r' {
			rawLine = rawLine[:len(rawLine)-1]
		}
		if bytes.ContainsRune(rawLine, '\r') {
			return nil, fmt.Errorf("%w: bare carriage return", ErrMalformed)
		}
		if len(bytes.TrimSpace(rawLine)) == 0 {
			return nil, fmt.Errorf("%w: blank record", ErrMalformed)
		}
		fields := bytes.Fields(rawLine)
		if len(fields) != 2 && len(fields) != 3 {
			return nil, fmt.Errorf("%w: each record requires UNIT_FILE STATE [PRESET]", ErrMalformed)
		}
		identity, state := string(fields[0]), string(fields[1])
		if !strings.HasSuffix(identity, ".service") {
			return nil, fmt.Errorf("%w: unit identity must end in .service", ErrMalformed)
		}
		if err := validateMetadataToken("unit_file_state", state); err != nil {
			return nil, err
		}
		attributes := []inventory.Attribute{{Name: "unit_file_state", Value: state}}
		candidate := parsedItem{state: state}
		if len(fields) == 3 {
			candidate.preset, candidate.hasPreset = string(fields[2]), true
			if err := validateMetadataToken("preset", candidate.preset); err != nil {
				return nil, err
			}
			attributes = append(attributes, inventory.Attribute{Name: "preset", Value: candidate.preset})
		}
		item, err := inventory.NewItem(identity, attributes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		candidate.item = item
		if existing, found := byIdentity[identity]; found {
			if existing.state != candidate.state || existing.preset != candidate.preset || existing.hasPreset != candidate.hasPreset {
				return nil, fmt.Errorf("%w: conflicting duplicate unit identity", ErrMalformed)
			}
			continue
		}
		byIdentity[identity] = candidate
		if len(byIdentity) > inventory.MaxSnapshotItems {
			return nil, fmt.Errorf("%w: unique unit count exceeds %d", ErrMalformed, inventory.MaxSnapshotItems)
		}
	}
	identities := make([]string, 0, len(byIdentity))
	for identity := range byIdentity {
		identities = append(identities, identity)
	}
	sort.Strings(identities)
	items := make([]inventory.Item, 0, len(identities))
	for _, identity := range identities {
		items = append(items, byIdentity[identity].item)
	}
	return items, nil
}

func validateMetadataToken(field, value string) error {
	if value == "" || len(value) > MaxMetadataTokenBytes || !utf8.ValidString(value) {
		return fmt.Errorf("%w: %s must contain 1 to %d valid UTF-8 bytes", ErrMalformed, field, MaxMetadataTokenBytes)
	}
	for _, character := range value {
		if unicode.IsSpace(character) || unicode.IsControl(character) {
			return fmt.Errorf("%w: %s contains whitespace or a control character", ErrMalformed, field)
		}
	}
	return nil
}
