// Package inventory defines bounded, source-independent current-inventory
// snapshots. It contains no collection, persistence, or runtime integration.
package inventory

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/infraforge/infraforge/internal/domain"
)

const (
	MaxSnapshotItems       = 4096
	MaxItemIdentityBytes   = 512
	MaxItemAttributes      = 32
	MaxAttributeNameBytes  = 64
	MaxAttributeValueBytes = 1024
	MaxItemPayloadBytes    = 8 * 1024
	MaxSnapshotBytes       = 4 * 1024 * 1024
	MaxReconciliationItems = 2 * MaxSnapshotItems
)

var (
	ErrInvalidSnapshot      = errors.New("invalid inventory snapshot")
	ErrIncompleteSnapshot   = errors.New("inventory snapshot is not complete")
	ErrBindingMismatch      = errors.New("inventory snapshot binding mismatch")
	ErrStaleSnapshot        = errors.New("inventory snapshot is stale")
	ErrEqualTimeConflict    = errors.New("equal-time inventory snapshots conflict")
	ErrReconciliationBounds = errors.New("inventory reconciliation exceeds bounds")
)

// Producer identifies the trusted provider/composition boundary. Inventory
// items cannot set or override it.
type Producer struct {
	source domain.DiscoverySource
}

func NewProducer(source domain.DiscoverySource) (Producer, error) {
	if err := domain.ValidateDiscoveryRequest(domain.DiscoveryRequest{
		ServerID: 1, Source: source,
		Capabilities: []domain.DiscoveryCapability{domain.DiscoveryCapabilityInstalledPackages},
		RequestedAt:  time.Unix(1, 0).UTC(),
	}); err != nil {
		return Producer{}, fmt.Errorf("validate inventory producer: %w", err)
	}
	return Producer{source: source}, nil
}

func (producer Producer) Source() domain.DiscoverySource { return producer.source }

// Attribute is bounded, approved non-secret inventory metadata. Attribute
// names are collector-controlled; arbitrary configuration bodies and logs do
// not belong in this model.
type Attribute struct {
	Name  string
	Value string
}

// Item holds a scope-specific canonical identity and a deterministic set of
// attributes. It deliberately has no server, source, command, or credential.
type Item struct {
	identity   string
	attributes []Attribute
}

func NewItem(identity string, attributes []Attribute) (Item, error) {
	if err := validateText("inventory item identity", identity, MaxItemIdentityBytes, true); err != nil {
		return Item{}, err
	}
	if len(attributes) > MaxItemAttributes {
		return Item{}, fmt.Errorf("inventory item exceeds %d attributes", MaxItemAttributes)
	}
	canonical := append([]Attribute(nil), attributes...)
	sort.Slice(canonical, func(i, j int) bool { return canonical[i].Name < canonical[j].Name })
	payloadBytes := 0
	for index, attribute := range canonical {
		if err := validateAttributeName(attribute.Name); err != nil {
			return Item{}, err
		}
		if err := validateText("inventory attribute value", attribute.Value, MaxAttributeValueBytes, false); err != nil {
			return Item{}, err
		}
		if index > 0 && canonical[index-1].Name == attribute.Name {
			return Item{}, fmt.Errorf("inventory attribute %q is duplicated", attribute.Name)
		}
		if payloadBytes > MaxItemPayloadBytes-len(attribute.Name)-len(attribute.Value) {
			return Item{}, fmt.Errorf("inventory item payload exceeds %d bytes", MaxItemPayloadBytes)
		}
		payloadBytes += len(attribute.Name) + len(attribute.Value)
	}
	return Item{identity: identity, attributes: canonical}, nil
}

func (item Item) Identity() string { return item.identity }

func (item Item) Attributes() []Attribute { return append([]Attribute(nil), item.attributes...) }

func (item Item) equal(other Item) bool {
	if item.identity != other.identity || len(item.attributes) != len(other.attributes) {
		return false
	}
	for index := range item.attributes {
		if item.attributes[index] != other.attributes[index] {
			return false
		}
	}
	return true
}

// Snapshot is immutable through its public API. Completeness is derived from
// the existing discovery capability state; there is no caller-set authority
// boolean.
type Snapshot struct {
	serverID    int64
	scope       domain.DiscoveryCapability
	producer    Producer
	collectedAt time.Time
	state       domain.DiscoveryCapabilityState
	items       []Item
}

func NewSnapshot(serverID int64, scope domain.DiscoveryCapability, producer Producer, collectedAt time.Time,
	state domain.DiscoveryCapabilityState, items []Item) (Snapshot, error) {
	snapshot := Snapshot{serverID: serverID, scope: scope, producer: producer,
		collectedAt: collectedAt.UTC(), state: state, items: cloneItems(items)}
	canonical, err := validateAndCanonicalizeSnapshot(snapshot)
	if err != nil {
		return Snapshot{}, err
	}
	return canonical, nil
}

func (snapshot Snapshot) ServerID() int64                        { return snapshot.serverID }
func (snapshot Snapshot) Scope() domain.DiscoveryCapability      { return snapshot.scope }
func (snapshot Snapshot) Producer() Producer                     { return snapshot.producer }
func (snapshot Snapshot) CollectedAt() time.Time                 { return snapshot.collectedAt }
func (snapshot Snapshot) State() domain.DiscoveryCapabilityState { return snapshot.state }
func (snapshot Snapshot) Items() []Item                          { return cloneItems(snapshot.items) }

func (snapshot Snapshot) complete() bool { return snapshot.state == domain.DiscoveryStateAvailable }

func validateAndCanonicalizeSnapshot(snapshot Snapshot) (Snapshot, error) {
	if snapshot.serverID < 1 {
		return Snapshot{}, fmt.Errorf("%w: server_id must be positive", ErrInvalidSnapshot)
	}
	if !inventoryScope(snapshot.scope) {
		return Snapshot{}, fmt.Errorf("%w: capability %q is not an inventory scope", ErrInvalidSnapshot, snapshot.scope)
	}
	if snapshot.producer.source == "" {
		return Snapshot{}, fmt.Errorf("%w: producer is required", ErrInvalidSnapshot)
	}
	if _, err := NewProducer(snapshot.producer.source); err != nil {
		return Snapshot{}, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
	}
	if snapshot.collectedAt.IsZero() {
		return Snapshot{}, fmt.Errorf("%w: collected_at is required", ErrInvalidSnapshot)
	}
	switch snapshot.state {
	case domain.DiscoveryStateAvailable, domain.DiscoveryStatePartial,
		domain.DiscoveryStateDenied, domain.DiscoveryStateUnavailable,
		domain.DiscoveryStateFailed, domain.DiscoveryStateUnsupported:
	default:
		return Snapshot{}, fmt.Errorf("%w: invalid capability state", ErrInvalidSnapshot)
	}
	if snapshot.state != domain.DiscoveryStateAvailable && snapshot.state != domain.DiscoveryStatePartial && len(snapshot.items) != 0 {
		return Snapshot{}, fmt.Errorf("%w: state %q cannot contain inventory items", ErrInvalidSnapshot, snapshot.state)
	}
	if len(snapshot.items) > MaxSnapshotItems {
		return Snapshot{}, fmt.Errorf("%w: snapshot exceeds %d items", ErrInvalidSnapshot, MaxSnapshotItems)
	}

	byIdentity := make(map[string]Item, len(snapshot.items))
	totalBytes := 0
	for _, item := range snapshot.items {
		validated, err := NewItem(item.identity, item.attributes)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
		}
		itemBytes := inventoryItemBytes(validated)
		if totalBytes > MaxSnapshotBytes-itemBytes {
			return Snapshot{}, fmt.Errorf("%w: snapshot exceeds %d bytes", ErrInvalidSnapshot, MaxSnapshotBytes)
		}
		totalBytes += itemBytes
		if existing, found := byIdentity[validated.identity]; found {
			if !existing.equal(validated) {
				return Snapshot{}, fmt.Errorf("%w: conflicting duplicate identity %q", ErrInvalidSnapshot, validated.identity)
			}
			continue
		}
		byIdentity[validated.identity] = validated
	}
	identities := make([]string, 0, len(byIdentity))
	for identity := range byIdentity {
		identities = append(identities, identity)
	}
	sort.Strings(identities)
	canonicalItems := make([]Item, 0, len(identities))
	for _, identity := range identities {
		canonicalItems = append(canonicalItems, cloneItem(byIdentity[identity]))
	}
	snapshot.collectedAt = snapshot.collectedAt.UTC()
	snapshot.items = canonicalItems
	return snapshot, nil
}

func inventoryScope(scope domain.DiscoveryCapability) bool {
	switch scope {
	case domain.DiscoveryCapabilityInstalledPackages, domain.DiscoveryCapabilityServices,
		domain.DiscoveryCapabilityNetwork, domain.DiscoveryCapabilityContainers:
		return true
	default:
		return false
	}
}

func validateAttributeName(name string) error {
	if len(name) == 0 || len(name) > MaxAttributeNameBytes || !utf8.ValidString(name) {
		return fmt.Errorf("inventory attribute name must contain 1 to %d valid UTF-8 bytes", MaxAttributeNameBytes)
	}
	for _, character := range name {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' ||
			character == '_' || character == '-' || character == '.' {
			continue
		}
		return errors.New("inventory attribute name contains an invalid character")
	}
	collapsed := strings.NewReplacer("_", "", "-", "", ".", "").Replace(name)
	for _, prohibited := range []string{
		"password", "passwd", "secret", "token", "credential", "privatekey", "cookie", "authorization",
	} {
		if strings.Contains(collapsed, prohibited) {
			return errors.New("inventory attribute name identifies prohibited secret material")
		}
	}
	return nil
}

func validateText(field, value string, maximum int, rejectEdgeWhitespace bool) error {
	if value == "" || len(value) > maximum || !utf8.ValidString(value) {
		return fmt.Errorf("%s must contain 1 to %d valid UTF-8 bytes", field, maximum)
	}
	if rejectEdgeWhitespace && strings.TrimSpace(value) != value {
		return fmt.Errorf("%s cannot contain leading or trailing whitespace", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func inventoryItemBytes(item Item) int {
	total := len(item.identity)
	for _, attribute := range item.attributes {
		total += len(attribute.Name) + len(attribute.Value)
	}
	return total
}

func cloneItem(item Item) Item {
	return Item{identity: item.identity, attributes: append([]Attribute(nil), item.attributes...)}
}

func cloneItems(items []Item) []Item {
	result := make([]Item, len(items))
	for index, item := range items {
		result[index] = cloneItem(item)
	}
	return result
}
