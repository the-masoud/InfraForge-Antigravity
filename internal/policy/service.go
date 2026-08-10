package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/store"
)

var (
	ErrDenied           = errors.New("operation denied by policy")
	ErrApprovalRequired = errors.New("operation requires human approval")
)

type Operation struct {
	Name       string   `json:"operation"`
	ServerID   int64    `json:"serverId"`
	ServerName string   `json:"serverName"`
	Host       string   `json:"host"`
	Executable string   `json:"executable,omitempty"`
	Arguments  []string `json:"arguments,omitempty"`
	Path       string   `json:"path,omitempty"`
	Risk       string   `json:"risk"`
	Reason     string   `json:"reason,omitempty"`
}

type Decision struct {
	Allowed          bool
	PolicyID         int64
	PolicyName       string
	Risk             string
	ApprovalRequired bool
	TargetCIDRs      []netip.Prefix
	Payload          []byte
	Digest           string
}

type Service struct {
	store *store.Store
}

func New(repository *store.Store) *Service {
	return &Service{store: repository}
}

func (s *Service) Evaluate(ctx context.Context, actor domain.Actor, operation Operation) (Decision, error) {
	if !actor.CanServer(operation.ServerID) {
		return Decision{}, ErrDenied
	}
	permission := "operations.read"
	if operation.Risk != "read" {
		permission = "operations.write"
	}
	if !actor.Can(permission) {
		return Decision{}, ErrDenied
	}
	payload, err := canonicalPayload(operation)
	if err != nil {
		return Decision{}, err
	}
	hash := sha256.Sum256(payload)
	decision := Decision{Risk: operation.Risk, Payload: payload, Digest: hex.EncodeToString(hash[:])}
	policies, err := s.store.ListPolicies(ctx)
	if err != nil {
		return Decision{}, err
	}
	for _, item := range policies {
		if !item.Enabled || !matches(item, actor, operation) {
			continue
		}
		decision.PolicyID, decision.PolicyName = item.ID, item.Name
		decision.Risk, decision.ApprovalRequired = item.Risk, item.ApprovalRequired
		decision.TargetCIDRs, err = parsePrefixes(item.TargetCIDRs)
		if err != nil {
			return Decision{}, err
		}
		if item.Effect == "deny" {
			return decision, ErrDenied
		}
		if operation.Risk != "read" && len(decision.TargetCIDRs) == 0 {
			return decision, ErrDenied
		}
		decision.Allowed = true
		return decision, nil
	}
	// Read-only inventory and health operations are safe built-ins. All remote
	// mutation remains deny-by-default until an explicit allow policy exists.
	if operation.Risk == "read" && (operation.Name == "server_check" ||
		operation.Name == "server_discover" ||
		operation.Name == "server_read_file" || operation.Name == "server_list_directory" ||
		operation.Name == "server_status" || operation.Name == "server_services" ||
		operation.Name == "server_logs" || operation.Name == "server_report") {
		decision.Allowed = true
		return decision, nil
	}
	return decision, ErrDenied
}

func (s *Service) Authorize(
	ctx context.Context,
	actor domain.Actor,
	operation Operation,
	approvalID int64,
) (Decision, error) {
	decision, err := s.Evaluate(ctx, actor, operation)
	if err != nil {
		return decision, err
	}
	if decision.ApprovalRequired || operation.Risk == "destructive" {
		if approvalID == 0 {
			return decision, ErrApprovalRequired
		}
		if err := s.store.ConsumeApproval(ctx, approvalID, decision.Digest); err != nil {
			return decision, err
		}
	}
	return decision, nil
}

// AuthorizeScheduled validates and binds an approval without consuming a run.
// The scheduler consumes the bounded allowance only when it enqueues a run.
func (s *Service) AuthorizeScheduled(ctx context.Context, actor domain.Actor, operation Operation, approvalID int64) (Decision, error) {
	decision, err := s.Evaluate(ctx, actor, operation)
	if err != nil {
		return decision, err
	}
	if operation.Risk == "read" && !decision.ApprovalRequired {
		return decision, nil
	}
	if approvalID < 1 {
		return decision, ErrApprovalRequired
	}
	approval, err := s.store.GetApproval(ctx, approvalID)
	if err != nil || approval.Status != "approved" || approval.PayloadDigest != decision.Digest || approval.ServerScope != strconv.FormatInt(operation.ServerID, 10) || !approval.ExpiresAt.After(time.Now().UTC()) || approval.UsedRuns >= approval.MaxRuns {
		return decision, errors.New("approval is invalid, expired, consumed, or bound to a different payload")
	}
	return decision, nil
}

func (s *Service) RequestApproval(
	ctx context.Context,
	actor domain.Actor,
	operation Operation,
	reason string,
	maxRuns int,
	expiresAt time.Time,
) (domain.Approval, error) {
	decision, err := s.Evaluate(ctx, actor, operation)
	if err != nil {
		return domain.Approval{}, err
	}
	if operation.Risk == "read" {
		return domain.Approval{}, errors.New("read-only operations do not require approval")
	}
	return s.store.CreateApproval(ctx, actor, operation.Name, strconv.FormatInt(operation.ServerID, 10),
		decision.Digest, decision.Payload, decision.Risk, reason, maxRuns, expiresAt)
}

func ResolveAllowedTarget(ctx context.Context, host string, prefixes []netip.Prefix) (netip.Addr, error) {
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, address := range addresses {
		address = address.Unmap()
		if disallowedSpecial(address) {
			continue
		}
		if len(prefixes) == 0 {
			return address, nil
		}
		for _, prefix := range prefixes {
			if prefix.Contains(address) {
				return address, nil
			}
		}
	}
	return netip.Addr{}, errors.New("SSH destination is outside the policy-approved networks")
}

func canonicalPayload(operation Operation) ([]byte, error) {
	return json.Marshal(operation)
}

func matches(item domain.Policy, actor domain.Actor, operation Operation) bool {
	if item.Operation != "*" && item.Operation != operation.Name {
		return false
	}
	if !scopeMatches(item.ActorScope, actor.Type, actor.ID) ||
		!serverMatches(item.ServerScope, operation.ServerID) {
		return false
	}
	if item.Executable != "" && item.Executable != "*" && item.Executable != operation.Executable {
		return false
	}
	if item.ArgumentPattern != "" {
		expression, err := regexp.Compile(item.ArgumentPattern)
		if err != nil || !expression.MatchString(strings.Join(operation.Arguments, "\x00")) {
			return false
		}
	}
	if item.PathPrefix != "" && !pathWithin(operation.Path, item.PathPrefix) {
		return false
	}
	return true
}

func scopeMatches(scope, actorType string, actorID int64) bool {
	if scope == "" || scope == "*" {
		return true
	}
	want := actorType + ":" + strconv.FormatInt(actorID, 10)
	for _, item := range strings.Split(scope, ",") {
		if strings.TrimSpace(item) == want {
			return true
		}
	}
	return false
}

func serverMatches(scope string, serverID int64) bool {
	if scope == "" || scope == "*" {
		return true
	}
	want := strconv.FormatInt(serverID, 10)
	for _, item := range strings.Split(scope, ",") {
		if strings.TrimSpace(item) == want {
			return true
		}
	}
	return false
}

func pathWithin(candidate, prefix string) bool {
	candidate, prefix = path.Clean(candidate), path.Clean(prefix)
	return candidate == prefix || strings.HasPrefix(candidate, strings.TrimSuffix(prefix, "/")+"/")
}

func parsePrefixes(value string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, err
			}
			result = append(result, prefix)
		}
	}
	return result, nil
}

func ParseTargetCIDRs(value string) ([]netip.Prefix, error) {
	return parsePrefixes(value)
}

func disallowedSpecial(address netip.Addr) bool {
	return !address.IsValid() || address.IsUnspecified() || address.IsMulticast()
}
