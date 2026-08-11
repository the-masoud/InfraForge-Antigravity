package actions

import (
	"errors"
	"fmt"
	"github.com/infraforge/infraforge/internal/domain"
)

var (
	ErrActionTypeUnknown = errors.New("unknown action type")
	ErrActionNotEligible = errors.New("action is not eligible for autonomous execution")
)

type CatalogEntry struct {
	ActionType            string            `json:"action_type"`
	DisplayName           string            `json:"display_name"`
	Description           string            `json:"description"`
	RiskLevel             domain.ActionRisk `json:"risk_level"`
	AutonomousEligible    bool              `json:"autonomous_eligible"`
	RequiresMaintenance   bool              `json:"requires_maintenance"`
	VerificationStrategy  string            `json:"verification_strategy"`
	DefaultTimeoutSeconds int               `json:"default_timeout_seconds"`
}

type Catalog struct {
	entries map[string]CatalogEntry
}

func DefaultCatalog() *Catalog {
	c := &Catalog{entries: make(map[string]CatalogEntry)}
	c.register(CatalogEntry{
		ActionType:            string(domain.ActionRestartService),
		DisplayName:           "Restart Service",
		Description:           "Restarts a systemd service (systemctl restart)",
		RiskLevel:             domain.ActionRiskModerate,
		AutonomousEligible:    true,
		RequiresMaintenance:   false,
		VerificationStrategy:  "systemctl_is_active",
		DefaultTimeoutSeconds: 60,
	})
	c.register(CatalogEntry{
		ActionType:            "start_service",
		DisplayName:           "Start Service",
		Description:           "Starts an inactive systemd service (systemctl start)",
		RiskLevel:             domain.ActionRiskModerate,
		AutonomousEligible:    true,
		RequiresMaintenance:   false,
		VerificationStrategy:  "systemctl_is_active",
		DefaultTimeoutSeconds: 60,
	})
	c.register(CatalogEntry{
		ActionType:            "stop_service",
		DisplayName:           "Stop Service",
		Description:           "Stops an active systemd service (systemctl stop)",
		RiskLevel:             domain.ActionRiskHigh,
		AutonomousEligible:    false,
		RequiresMaintenance:   true,
		VerificationStrategy:  "systemctl_is_inactive",
		DefaultTimeoutSeconds: 60,
	})
	c.register(CatalogEntry{
		ActionType:            "reload_service",
		DisplayName:           "Reload Service Configuration",
		Description:           "Reloads systemd service configuration (systemctl reload)",
		RiskLevel:             domain.ActionRiskLow,
		AutonomousEligible:    true,
		RequiresMaintenance:   false,
		VerificationStrategy:  "systemctl_is_active",
		DefaultTimeoutSeconds: 30,
	})
	c.register(CatalogEntry{
		ActionType:            "enable_service",
		DisplayName:           "Enable Service Autostart",
		Description:           "Enables systemd service autostart on boot (systemctl enable)",
		RiskLevel:             domain.ActionRiskModerate,
		AutonomousEligible:    false,
		RequiresMaintenance:   false,
		VerificationStrategy:  "systemctl_is_enabled",
		DefaultTimeoutSeconds: 30,
	})
	c.register(CatalogEntry{
		ActionType:            "disable_service",
		DisplayName:           "Disable Service Autostart",
		Description:           "Disables systemd service autostart on boot (systemctl disable)",
		RiskLevel:             domain.ActionRiskHigh,
		AutonomousEligible:    false,
		RequiresMaintenance:   true,
		VerificationStrategy:  "systemctl_is_disabled",
		DefaultTimeoutSeconds: 30,
	})
	c.register(CatalogEntry{
		ActionType:            "service_status",
		DisplayName:           "Check Service Status",
		Description:           "Queries systemd active status for a target service",
		RiskLevel:             domain.ActionRiskLow,
		AutonomousEligible:    true,
		RequiresMaintenance:   false,
		VerificationStrategy:  "systemctl_is_active",
		DefaultTimeoutSeconds: 10,
	})
	c.register(CatalogEntry{
		ActionType:            "collect_diagnostics",
		DisplayName:           "Collect Diagnostics",
		Description:           "Collects bounded system facts and recent journal logs",
		RiskLevel:             domain.ActionRiskLow,
		AutonomousEligible:    true,
		RequiresMaintenance:   false,
		VerificationStrategy:  "facts_collected",
		DefaultTimeoutSeconds: 30,
	})
	return c
}

func (c *Catalog) register(entry CatalogEntry) {
	c.entries[entry.ActionType] = entry
}

func (c *Catalog) Get(actionType string) (CatalogEntry, error) {
	entry, ok := c.entries[actionType]
	if !ok {
		return CatalogEntry{}, fmt.Errorf("%w: %s", ErrActionTypeUnknown, actionType)
	}
	return entry, nil
}

func (c *Catalog) List() []CatalogEntry {
	list := make([]CatalogEntry, 0, len(c.entries))
	for _, entry := range c.entries {
		list = append(list, entry)
	}
	return list
}
