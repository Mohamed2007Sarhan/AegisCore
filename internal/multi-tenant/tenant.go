package tenant

import (
	"errors"
	"sync"
	"time"

	"security-core/internal/logger"
)

type Organization struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Status      string    `json:"status"` // "active" or "disabled"
	RiskScore   float64   `json:"risk_score"`
	AssetsCount int       `json:"assets_count"`
	CreatedAt   time.Time `json:"created_at"`
}

type TenantManager struct {
	mu            sync.RWMutex
	log           *logger.Logger
	organizations map[string]Organization
}

func NewTenantManager(log *logger.Logger) *TenantManager {
	tm := &TenantManager{
		log:           log.WithComponent("tenant-manager"),
		organizations: make(map[string]Organization),
	}

	// Bootstrap default enterprise tenants
	tm.organizations["org-alpha"] = Organization{
		ID:          "org-alpha",
		Name:        "Alpha Corp (Production)",
		Status:      "active",
		RiskScore:   3.2,
		AssetsCount: 450,
		CreatedAt:   time.Now().Add(-720 * time.Hour),
	}
	tm.organizations["org-beta"] = Organization{
		ID:          "org-beta",
		Name:        "Beta LLC (Staging)",
		Status:      "active",
		RiskScore:   5.8,
		AssetsCount: 120,
		CreatedAt:   time.Now().Add(-240 * time.Hour),
	}

	return tm
}

func (tm *TenantManager) GetOrganizations() []Organization {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	list := make([]Organization, 0, len(tm.organizations))
	for _, org := range tm.organizations {
		list = append(list, org)
	}
	return list
}

func (tm *TenantManager) CreateOrganization(id, name string, assets int) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if _, exists := tm.organizations[id]; exists {
		return errors.New("organization ID already exists")
	}

	tm.organizations[id] = Organization{
		ID:          id,
		Name:        name,
		Status:      "active",
		RiskScore:   1.0,
		AssetsCount: assets,
		CreatedAt:   time.Now(),
	}

	tm.log.Info("New organization tenant registered", map[string]interface{}{"org_id": id, "name": name})
	return nil
}

func (tm *TenantManager) UpdateStatus(id, status string) error {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	org, exists := tm.organizations[id];
	if !exists {
		return errors.New("organization not found")
	}

	org.Status = status
	tm.organizations[id] = org
	tm.log.Warn("Organization status mutated", map[string]interface{}{"org_id": id, "status": status})
	return nil
}

func (tm *TenantManager) IsolateAsset(tenantID string, requestTenantID string) error {
	if tenantID != requestTenantID {
		return errors.New("multi-tenant security violation: unauthorized access attempt to segregated organization data space")
	}
	return nil
}
