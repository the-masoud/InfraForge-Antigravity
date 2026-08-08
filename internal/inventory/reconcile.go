package inventory

import (
	"fmt"
	"sort"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

type Update struct {
	before Item
	after  Item
}

func (update Update) Before() Item { return cloneItem(update.before) }
func (update Update) After() Item  { return cloneItem(update.after) }

// AuthoritativeResult can only be populated by Reconcile. A zero value is not
// an authoritative plan. Removed means absent from newer complete knowledge;
// it is never a remote-delete instruction.
type AuthoritativeResult struct {
	serverID            int64
	scope               domain.DiscoveryCapability
	producer            Producer
	previousCollectedAt *time.Time
	collectedAt         time.Time
	authoritative       bool
	replay              bool
	added               []Item
	updated             []Update
	unchanged           []Item
	removed             []Item
}

func (result AuthoritativeResult) ServerID() int64                   { return result.serverID }
func (result AuthoritativeResult) Scope() domain.DiscoveryCapability { return result.scope }
func (result AuthoritativeResult) Producer() Producer                { return result.producer }
func (result AuthoritativeResult) CollectedAt() time.Time            { return result.collectedAt }
func (result AuthoritativeResult) IsReplay() bool                    { return result.replay }
func (result AuthoritativeResult) IsAuthoritative() bool             { return result.authoritative }
func (result AuthoritativeResult) Added() []Item                     { return cloneItems(result.added) }
func (result AuthoritativeResult) Unchanged() []Item                 { return cloneItems(result.unchanged) }
func (result AuthoritativeResult) Removed() []Item                   { return cloneItems(result.removed) }
func (result AuthoritativeResult) Updated() []Update {
	updates := make([]Update, len(result.updated))
	for index, update := range result.updated {
		updates[index] = Update{before: cloneItem(update.before), after: cloneItem(update.after)}
	}
	return updates
}
func (result AuthoritativeResult) PreviousCollectedAt() (time.Time, bool) {
	if result.previousCollectedAt == nil {
		return time.Time{}, false
	}
	return *result.previousCollectedAt, true
}

// Reconcile performs one pure authoritative comparison. Only an available,
// validated new snapshot may return an AuthoritativeResult.
func Reconcile(previous *Snapshot, next Snapshot) (AuthoritativeResult, error) {
	canonicalNext, err := validateAndCanonicalizeSnapshot(next)
	if err != nil {
		return AuthoritativeResult{}, err
	}
	if !canonicalNext.complete() {
		return AuthoritativeResult{}, fmt.Errorf("%w: new snapshot state is %q", ErrIncompleteSnapshot, canonicalNext.state)
	}
	result := AuthoritativeResult{serverID: canonicalNext.serverID, scope: canonicalNext.scope,
		producer: canonicalNext.producer, collectedAt: canonicalNext.collectedAt, authoritative: true}
	if previous == nil {
		result.added = cloneItems(canonicalNext.items)
		return result, nil
	}

	canonicalPrevious, err := validateAndCanonicalizeSnapshot(*previous)
	if err != nil {
		return AuthoritativeResult{}, err
	}
	if !canonicalPrevious.complete() {
		return AuthoritativeResult{}, fmt.Errorf("%w: previous snapshot state is %q", ErrIncompleteSnapshot, canonicalPrevious.state)
	}
	if canonicalPrevious.serverID != canonicalNext.serverID || canonicalPrevious.scope != canonicalNext.scope ||
		canonicalPrevious.producer != canonicalNext.producer {
		return AuthoritativeResult{}, ErrBindingMismatch
	}

	comparison := canonicalNext.collectedAt.Compare(canonicalPrevious.collectedAt)
	if comparison < 0 {
		return AuthoritativeResult{}, ErrStaleSnapshot
	}
	if comparison == 0 {
		if !sameInventory(canonicalPrevious.items, canonicalNext.items) {
			return AuthoritativeResult{}, ErrEqualTimeConflict
		}
		previousTime := canonicalPrevious.collectedAt
		result.previousCollectedAt = &previousTime
		result.replay = true
		result.unchanged = cloneItems(canonicalNext.items)
		return result, nil
	}

	previousTime := canonicalPrevious.collectedAt
	result.previousCollectedAt = &previousTime
	previousByID := indexItems(canonicalPrevious.items)
	nextByID := indexItems(canonicalNext.items)
	identities := make([]string, 0, len(previousByID)+len(nextByID))
	seen := make(map[string]struct{}, len(previousByID)+len(nextByID))
	for identity := range previousByID {
		seen[identity] = struct{}{}
		identities = append(identities, identity)
	}
	for identity := range nextByID {
		if _, exists := seen[identity]; !exists {
			identities = append(identities, identity)
		}
	}
	if len(identities) > MaxReconciliationItems {
		return AuthoritativeResult{}, ErrReconciliationBounds
	}
	sort.Strings(identities)
	for _, identity := range identities {
		before, existed := previousByID[identity]
		after, exists := nextByID[identity]
		switch {
		case !existed:
			result.added = append(result.added, cloneItem(after))
		case !exists:
			result.removed = append(result.removed, cloneItem(before))
		case before.equal(after):
			result.unchanged = append(result.unchanged, cloneItem(after))
		default:
			result.updated = append(result.updated, Update{before: cloneItem(before), after: cloneItem(after)})
		}
	}
	return result, nil
}

func indexItems(items []Item) map[string]Item {
	result := make(map[string]Item, len(items))
	for _, item := range items {
		result[item.identity] = item
	}
	return result
}

func sameInventory(left, right []Item) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !left[index].equal(right[index]) {
			return false
		}
	}
	return true
}
