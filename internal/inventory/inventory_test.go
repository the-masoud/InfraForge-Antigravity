package inventory

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

var testTime = time.Date(2026, 8, 10, 12, 0, 0, 123, time.FixedZone("offset", 3*60*60+30*60))

func testProducer(t *testing.T, source domain.DiscoverySource) Producer {
	t.Helper()
	producer, err := NewProducer(source)
	if err != nil {
		t.Fatal(err)
	}
	return producer
}

func testItem(t *testing.T, identity, version string) Item {
	t.Helper()
	item, err := NewItem(identity, []Attribute{{Name: "version", Value: version}})
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func testSnapshot(t *testing.T, serverID int64, scope domain.DiscoveryCapability, source domain.DiscoverySource,
	collectedAt time.Time, state domain.DiscoveryCapabilityState, items ...Item) Snapshot {
	t.Helper()
	snapshot, err := NewSnapshot(serverID, scope, testProducer(t, source), collectedAt, state, items)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func identities(items []Item) []string {
	result := make([]string, len(items))
	for index, item := range items {
		result[index] = item.Identity()
	}
	return result
}

func TestFirstCompleteSnapshotAndEmptyBaseline(t *testing.T) {
	a := testItem(t, "A", "1")
	b := testItem(t, "B", "1")
	first := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, b, a)
	result, err := Reconcile(nil, first)
	if err != nil {
		t.Fatal(err)
	}
	if got := identities(result.Added()); !reflect.DeepEqual(got, []string{"A", "B"}) ||
		len(result.Updated()) != 0 || len(result.Unchanged()) != 0 || len(result.Removed()) != 0 {
		t.Fatalf("first reconciliation = added %v updated %v unchanged %v removed %v",
			got, result.Updated(), result.Unchanged(), result.Removed())
	}
	if !result.IsAuthoritative() || (AuthoritativeResult{}).IsAuthoritative() {
		t.Fatal("authoritative result marker is not constructor-controlled")
	}
	if _, exists := result.PreviousCollectedAt(); exists {
		t.Fatal("first snapshot fabricated a previous baseline")
	}

	empty := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable)
	emptyResult, err := Reconcile(nil, empty)
	if err != nil {
		t.Fatal(err)
	}
	if len(emptyResult.Added())+len(emptyResult.Updated())+len(emptyResult.Unchanged())+len(emptyResult.Removed()) != 0 {
		t.Fatal("complete empty first snapshot produced changes")
	}
}

func TestAuthoritativeReconciliationClassifiesEveryChange(t *testing.T) {
	previous := testSnapshot(t, 7, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
		testTime, domain.DiscoveryStateAvailable,
		testItem(t, "C", "1"), testItem(t, "A", "1"), testItem(t, "B", "1"))
	next := testSnapshot(t, 7, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
		testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable,
		testItem(t, "D", "1"), testItem(t, "C", "2"), testItem(t, "A", "1"))
	result, err := Reconcile(&previous, next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(identities(result.Added()), []string{"D"}) ||
		!reflect.DeepEqual(identities(result.Unchanged()), []string{"A"}) ||
		!reflect.DeepEqual(identities(result.Removed()), []string{"B"}) || len(result.Updated()) != 1 ||
		result.Updated()[0].Before().Identity() != "C" || result.Updated()[0].After().Attributes()[0].Value != "2" {
		t.Fatalf("unexpected reconciliation: added=%v updated=%v unchanged=%v removed=%v",
			identities(result.Added()), result.Updated(), identities(result.Unchanged()), identities(result.Removed()))
	}
}

func TestCompleteEmptyNewSnapshotRemovesAll(t *testing.T) {
	previous := testSnapshot(t, 1, domain.DiscoveryCapabilityContainers, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, testItem(t, "A", "1"), testItem(t, "B", "1"))
	next := testSnapshot(t, 1, domain.DiscoveryCapabilityContainers, domain.DiscoverySourceLocalAgent,
		testTime.Add(time.Second), domain.DiscoveryStateAvailable)
	result, err := Reconcile(&previous, next)
	if err != nil || !reflect.DeepEqual(identities(result.Removed()), []string{"A", "B"}) {
		t.Fatalf("empty reconciliation removed=%v err=%v", identities(result.Removed()), err)
	}
}

func TestIncompleteNewSnapshotsCannotProduceAuthority(t *testing.T) {
	states := []domain.DiscoveryCapabilityState{
		domain.DiscoveryStatePartial, domain.DiscoveryStateDenied, domain.DiscoveryStateUnavailable,
		domain.DiscoveryStateFailed, domain.DiscoveryStateUnsupported,
	}
	for _, state := range states {
		t.Run(string(state), func(t *testing.T) {
			items := []Item(nil)
			if state == domain.DiscoveryStatePartial {
				items = []Item{testItem(t, "observed", "1")}
			}
			next := testSnapshot(t, 1, domain.DiscoveryCapabilityInstalledPackages, domain.DiscoverySourceLocalAgent,
				testTime, state, items...)
			result, err := Reconcile(nil, next)
			if !errors.Is(err, ErrIncompleteSnapshot) || len(result.Removed()) != 0 {
				t.Fatalf("state %s result=%+v err=%v", state, result, err)
			}
		})
	}
}

func TestIncompletePreviousBaselineIsRejected(t *testing.T) {
	previous := testSnapshot(t, 1, domain.DiscoveryCapabilityNetwork, domain.DiscoverySourceCloudAPI,
		testTime, domain.DiscoveryStatePartial, testItem(t, "eth0", "up"))
	next := testSnapshot(t, 1, domain.DiscoveryCapabilityNetwork, domain.DiscoverySourceCloudAPI,
		testTime.Add(time.Second), domain.DiscoveryStateAvailable)
	result, err := Reconcile(&previous, next)
	if !errors.Is(err, ErrIncompleteSnapshot) || len(result.Removed()) != 0 {
		t.Fatalf("non-authoritative baseline result=%+v err=%v", result, err)
	}
}

func TestRemovalRequiresEveryAuthorityInvariant(t *testing.T) {
	a := testItem(t, "A", "1")
	base := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
		testTime, domain.DiscoveryStateAvailable, a)
	valid := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
		testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable)
	result, err := Reconcile(&base, valid)
	if err != nil || !reflect.DeepEqual(identities(result.Removed()), []string{"A"}) {
		t.Fatalf("valid authority did not produce removal: result=%+v err=%v", result, err)
	}

	cases := []struct {
		name string
		next Snapshot
	}{
		{"partial", testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
			testTime.Add(time.Nanosecond), domain.DiscoveryStatePartial)},
		{"stale", testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
			testTime.Add(-time.Nanosecond), domain.DiscoveryStateAvailable)},
		{"equal conflict", testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
			testTime, domain.DiscoveryStateAvailable)},
		{"server", testSnapshot(t, 2, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
			testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable)},
		{"scope", testSnapshot(t, 1, domain.DiscoveryCapabilityContainers, domain.DiscoverySourceLinuxSSH,
			testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable)},
		{"producer", testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
			testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable)},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result, err := Reconcile(&base, test.next)
			if err == nil || result.IsAuthoritative() || len(result.Removed()) != 0 {
				t.Fatalf("unsafe removal evidence result=%+v err=%v", result, err)
			}
		})
	}
}

func TestServerScopeAndProducerBindings(t *testing.T) {
	base := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
		testTime, domain.DiscoveryStateAvailable, testItem(t, "A", "1"))
	tests := []struct {
		name string
		next Snapshot
	}{
		{"server", testSnapshot(t, 2, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLinuxSSH,
			testTime.Add(time.Second), domain.DiscoveryStateAvailable)},
		{"scope", testSnapshot(t, 1, domain.DiscoveryCapabilityContainers, domain.DiscoverySourceLinuxSSH,
			testTime.Add(time.Second), domain.DiscoveryStateAvailable)},
		{"producer", testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
			testTime.Add(time.Second), domain.DiscoveryStateAvailable)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := Reconcile(&base, test.next)
			if !errors.Is(err, ErrBindingMismatch) || len(result.Removed()) != 0 {
				t.Fatalf("binding result=%+v err=%v", result, err)
			}
		})
	}
}

func TestTemporalOrderingAndEqualTimeSemantics(t *testing.T) {
	base := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime.UTC(), domain.DiscoveryStateAvailable, testItem(t, "A", "1"))
	older := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime.Add(-time.Nanosecond), domain.DiscoveryStateAvailable)
	if result, err := Reconcile(&base, older); !errors.Is(err, ErrStaleSnapshot) || len(result.Removed()) != 0 {
		t.Fatalf("stale result=%+v err=%v", result, err)
	}

	equalIdentical := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, testItem(t, "A", "1"))
	replay, err := Reconcile(&base, equalIdentical)
	if err != nil || !replay.IsReplay() || !reflect.DeepEqual(identities(replay.Unchanged()), []string{"A"}) || len(replay.Removed()) != 0 {
		t.Fatalf("replay=%+v err=%v", replay, err)
	}

	equalConflict := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, testItem(t, "A", "2"))
	if result, err := Reconcile(&base, equalConflict); !errors.Is(err, ErrEqualTimeConflict) || len(result.Removed()) != 0 {
		t.Fatalf("equal conflict result=%+v err=%v", result, err)
	}

	newer := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime.Add(time.Nanosecond), domain.DiscoveryStateAvailable)
	if result, err := Reconcile(&base, newer); err != nil || !reflect.DeepEqual(identities(result.Removed()), []string{"A"}) {
		t.Fatalf("newer result=%+v err=%v", result, err)
	}
}

func TestDuplicateIdentityRules(t *testing.T) {
	a := testItem(t, "A", "1")
	identical, err := NewSnapshot(1, domain.DiscoveryCapabilityServices, testProducer(t, domain.DiscoverySourceLocalAgent),
		testTime, domain.DiscoveryStateAvailable, []Item{a, a})
	if err != nil || len(identical.Items()) != 1 {
		t.Fatalf("identical duplicate items=%v err=%v", identical.Items(), err)
	}
	if _, err := NewSnapshot(1, domain.DiscoveryCapabilityServices, testProducer(t, domain.DiscoverySourceLocalAgent),
		testTime, domain.DiscoveryStateAvailable, []Item{a, testItem(t, "A", "2")}); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("conflicting duplicate error = %v", err)
	}
}

func TestItemValidationAndIdentityPreservation(t *testing.T) {
	valid, err := NewItem("Pkg.Name 1:AMD64", []Attribute{{Name: "release", Value: "Ubuntu Server 24.04"}})
	if err != nil || valid.Identity() != "Pkg.Name 1:AMD64" {
		t.Fatalf("valid identity was normalized or rejected: %+v err=%v", valid, err)
	}
	tests := []struct {
		name       string
		identity   string
		attributes []Attribute
	}{
		{"empty", "", nil},
		{"invalid utf8", string([]byte{0xff}), nil},
		{"NUL", "bad\x00name", nil},
		{"control", "bad\nname", nil},
		{"edge whitespace", " A", nil},
		{"oversized", strings.Repeat("x", MaxItemIdentityBytes+1), nil},
		{"duplicate attribute", "A", []Attribute{{Name: "state", Value: "up"}, {Name: "state", Value: "down"}}},
		{"secret attribute", "A", []Attribute{{Name: "api_token", Value: "hidden"}}},
		{"private key attribute", "A", []Attribute{{Name: "private_key", Value: "hidden"}}},
		{"oversized value", "A", []Attribute{{Name: "value", Value: strings.Repeat("x", MaxAttributeValueBytes+1)}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewItem(test.identity, test.attributes); err == nil {
				t.Fatal("invalid inventory item was accepted")
			}
		})
	}
}

func TestSnapshotValidationAndBounds(t *testing.T) {
	producer := testProducer(t, domain.DiscoverySourceLocalAgent)
	if _, err := NewProducer("bad source"); err == nil {
		t.Fatal("invalid producer source was accepted")
	}
	item := testItem(t, "A", "1")
	tests := []struct {
		name   string
		server int64
		scope  domain.DiscoveryCapability
		time   time.Time
		state  domain.DiscoveryCapabilityState
		items  []Item
	}{
		{"server", 0, domain.DiscoveryCapabilityServices, testTime, domain.DiscoveryStateAvailable, nil},
		{"scope scalar", 1, domain.DiscoveryCapabilitySystemInformation, testTime, domain.DiscoveryStateAvailable, nil},
		{"scope unknown", 1, "unknown", testTime, domain.DiscoveryStateAvailable, nil},
		{"time", 1, domain.DiscoveryCapabilityServices, time.Time{}, domain.DiscoveryStateAvailable, nil},
		{"state", 1, domain.DiscoveryCapabilityServices, testTime, "unknown", nil},
		{"denied with item", 1, domain.DiscoveryCapabilityServices, testTime, domain.DiscoveryStateDenied, []Item{item}},
	}
	if _, err := NewSnapshot(1, domain.DiscoveryCapabilityServices, Producer{}, testTime,
		domain.DiscoveryStateAvailable, nil); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("zero producer error=%v", err)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewSnapshot(test.server, test.scope, producer, test.time, test.state, test.items); !errors.Is(err, ErrInvalidSnapshot) {
				t.Fatalf("invalid snapshot error=%v", err)
			}
		})
	}

	tooMany := make([]Item, MaxSnapshotItems+1)
	for index := range tooMany {
		tooMany[index] = testItem(t, fmt.Sprintf("item-%05d", index), "1")
	}
	if _, err := NewSnapshot(1, domain.DiscoveryCapabilityServices, producer, testTime,
		domain.DiscoveryStateAvailable, tooMany); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("too many items error=%v", err)
	}

	largeValue := strings.Repeat("x", MaxAttributeValueBytes)
	largeAttributes := make([]Attribute, MaxItemAttributes)
	for index := range largeAttributes {
		largeAttributes[index] = Attribute{Name: fmt.Sprintf("field%02d", index), Value: largeValue}
	}
	if _, err := NewItem("large", largeAttributes); err == nil {
		t.Fatal("aggregate item payload bound was not enforced")
	}

	boundedAttributes := make([]Attribute, 7)
	for index := range boundedAttributes {
		boundedAttributes[index] = Attribute{Name: fmt.Sprintf("field%02d", index), Value: largeValue}
	}
	aggregateItems := make([]Item, 600)
	for index := range aggregateItems {
		candidate, err := NewItem(fmt.Sprintf("large-%04d", index), boundedAttributes)
		if err != nil {
			t.Fatal(err)
		}
		aggregateItems[index] = candidate
	}
	if _, err := NewSnapshot(1, domain.DiscoveryCapabilityServices, producer, testTime,
		domain.DiscoveryStateAvailable, aggregateItems); !errors.Is(err, ErrInvalidSnapshot) {
		t.Fatalf("aggregate snapshot bound error=%v", err)
	}
}

func TestDeterministicOrderingIdempotencyAndOwnership(t *testing.T) {
	attributes := []Attribute{{Name: "z", Value: "last"}, {Name: "a", Value: "first"},
		{Name: "exact_number", Value: "9007199254740993"}}
	a, err := NewItem("A", attributes)
	if err != nil {
		t.Fatal(err)
	}
	b := testItem(t, "B", "1")
	previous := testSnapshot(t, 9, domain.DiscoveryCapabilityInstalledPackages, domain.DiscoverySourceLinuxSSH,
		testTime, domain.DiscoveryStateAvailable, b, a)
	next := testSnapshot(t, 9, domain.DiscoveryCapabilityInstalledPackages, domain.DiscoverySourceLinuxSSH,
		testTime.Add(time.Second), domain.DiscoveryStateAvailable, a, b)
	previousBefore, nextBefore := previous.Items(), next.Items()
	first, err := Reconcile(&previous, next)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Reconcile(&previous, next)
	if err != nil || !reflect.DeepEqual(first.Unchanged(), second.Unchanged()) ||
		!reflect.DeepEqual(identities(first.Unchanged()), []string{"A", "B"}) {
		t.Fatalf("non-deterministic results first=%v second=%v err=%v", first.Unchanged(), second.Unchanged(), err)
	}
	if !reflect.DeepEqual(previous.Items(), previousBefore) || !reflect.DeepEqual(next.Items(), nextBefore) {
		t.Fatal("reconciliation mutated caller snapshots")
	}
	returned := first.Unchanged()
	returned[0].attributes[0].Value = "mutated"
	if first.Unchanged()[0].Attributes()[0].Value == "mutated" {
		t.Fatal("result retained mutable output alias")
	}
	attributes[0].Value = "caller mutation"
	if a.Attributes()[2].Value != "last" || a.Attributes()[1].Value != "9007199254740993" {
		t.Fatal("item retained caller-owned attribute slice")
	}
}

func TestReconciliationUnionBoundIsStructural(t *testing.T) {
	previousItems := make([]Item, MaxSnapshotItems)
	nextItems := make([]Item, MaxSnapshotItems)
	for index := 0; index < MaxSnapshotItems; index++ {
		previousItems[index] = testItem(t, fmt.Sprintf("old-%04d", index), "1")
		nextItems[index] = testItem(t, fmt.Sprintf("new-%04d", index), "1")
	}
	previous := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, previousItems...)
	next := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime.Add(time.Second), domain.DiscoveryStateAvailable, nextItems...)
	result, err := Reconcile(&previous, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Added())+len(result.Removed()) != MaxReconciliationItems {
		t.Fatalf("union size=%d", len(result.Added())+len(result.Removed()))
	}
}

func TestMalformedInternalSnapshotFailsBeforeRemoval(t *testing.T) {
	previous := testSnapshot(t, 1, domain.DiscoveryCapabilityServices, domain.DiscoverySourceLocalAgent,
		testTime, domain.DiscoveryStateAvailable, testItem(t, "A", "1"))
	malformed := Snapshot{serverID: 1, scope: domain.DiscoveryCapabilityServices,
		producer: testProducer(t, domain.DiscoverySourceLocalAgent), collectedAt: testTime.Add(time.Second),
		state: domain.DiscoveryStateAvailable, items: []Item{{identity: "bad\x00identity"}}}
	result, err := Reconcile(&previous, malformed)
	if !errors.Is(err, ErrInvalidSnapshot) || len(result.Removed()) != 0 {
		t.Fatalf("malformed result=%+v err=%v", result, err)
	}
}
