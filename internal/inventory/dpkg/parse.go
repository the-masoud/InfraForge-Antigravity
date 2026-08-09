package dpkg

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/infraforge/infraforge/internal/inventory"
)

const (
	MaxPackageNameBytes  = inventory.MaxItemIdentityBytes
	MaxArchitectureBytes = 64
	MaxVersionBytes      = inventory.MaxAttributeValueBytes
)

type parsedItem struct {
	item         inventory.Item
	packageName  string
	architecture string
	version      string
}

func parseInstalledPackages(ctx context.Context, payload []byte, maxRecords int) ([]inventory.Item, error) {
	if len(payload) == 0 {
		return nil, nil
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
		if bytes.Count(rawLine, []byte{'\t'}) != 2 {
			return nil, fmt.Errorf("%w: each record requires PACKAGE_NAME<TAB>ARCHITECTURE<TAB>VERSION", ErrMalformed)
		}
		fields := bytes.Split(rawLine, []byte{'\t'})
		packageName, architecture, version := string(fields[0]), string(fields[1]), string(fields[2])
		if err := validatePackageName(packageName); err != nil {
			return nil, err
		}
		if err := validateArchitecture(architecture); err != nil {
			return nil, err
		}
		if err := validateVersion(version); err != nil {
			return nil, err
		}
		identity := packageName + ":" + architecture
		attributes := []inventory.Attribute{
			{Name: "package_name", Value: packageName},
			{Name: "architecture", Value: architecture},
			{Name: "version", Value: version},
		}
		item, err := inventory.NewItem(identity, attributes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		candidate := parsedItem{item: item, packageName: packageName, architecture: architecture, version: version}
		if existing, found := byIdentity[identity]; found {
			if existing.packageName != candidate.packageName || existing.architecture != candidate.architecture || existing.version != candidate.version {
				return nil, fmt.Errorf("%w: conflicting duplicate package identity", ErrMalformed)
			}
			continue
		}
		byIdentity[identity] = candidate
		if len(byIdentity) > inventory.MaxSnapshotItems {
			return nil, fmt.Errorf("%w: unique package count exceeds %d", ErrMalformed, inventory.MaxSnapshotItems)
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

func validatePackageName(value string) error {
	if len(value) < 2 || len(value) > MaxPackageNameBytes {
		return fmt.Errorf("%w: package name must contain 2 to %d bytes", ErrMalformed, MaxPackageNameBytes)
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		valid := character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
		if index > 0 {
			valid = valid || character == '+' || character == '-' || character == '.'
		}
		if !valid {
			return fmt.Errorf("%w: package name is not canonical Debian binary-package syntax", ErrMalformed)
		}
	}
	return nil
}

func validateArchitecture(value string) error {
	if len(value) == 0 || len(value) > MaxArchitectureBytes || !isASCIIAlphanumeric(value[0]) {
		return fmt.Errorf("%w: architecture must contain 1 to %d bytes", ErrMalformed, MaxArchitectureBytes)
	}
	for _, character := range []byte(value) {
		if isASCIIAlphanumeric(character) || character == '-' {
			continue
		}
		return fmt.Errorf("%w: architecture contains an invalid character", ErrMalformed)
	}
	for _, component := range strings.Split(value, "-") {
		if component == "any" {
			return fmt.Errorf("%w: architecture wildcard is not an installed binary architecture", ErrMalformed)
		}
	}
	return nil
}

func validateVersion(value string) error {
	if len(value) == 0 || len(value) > MaxVersionBytes {
		return fmt.Errorf("%w: version must contain 1 to %d bytes", ErrMalformed, MaxVersionBytes)
	}
	version := value
	if delimiter := strings.IndexByte(version, ':'); delimiter >= 0 {
		epoch := version[:delimiter]
		version = version[delimiter+1:]
		if epoch == "" || version == "" {
			return fmt.Errorf("%w: version epoch and upstream version must be non-empty", ErrMalformed)
		}
		for index := range epoch {
			if epoch[index] < '0' || epoch[index] > '9' {
				return fmt.Errorf("%w: version epoch must contain digits only", ErrMalformed)
			}
		}
	}

	upstream := version
	if delimiter := strings.LastIndexByte(version, '-'); delimiter >= 0 {
		upstream = version[:delimiter]
		revision := version[delimiter+1:]
		if revision == "" || !validVersionPart(revision, "+.~") {
			return fmt.Errorf("%w: Debian revision has invalid syntax", ErrMalformed)
		}
	}
	if upstream == "" || !validVersionPart(upstream, ".+-~") {
		return fmt.Errorf("%w: upstream version has invalid syntax", ErrMalformed)
	}
	return nil
}

func validVersionPart(value, punctuation string) bool {
	for index := range value {
		if !isASCIIAlphanumeric(value[index]) && !strings.ContainsRune(punctuation, rune(value[index])) {
			return false
		}
	}
	return true
}

func isASCIIAlphanumeric(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9'
}
