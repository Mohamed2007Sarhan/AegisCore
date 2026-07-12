package permission

import (
	"errors"
	"sync"

	"security-core/internal/logger"
)

type PermissionEngine struct {
	mu          sync.RWMutex
	log         *logger.Logger
	roleMap     map[string][]string // role -> list of permitted actions
	customRoles map[string][]string
}

func NewPermissionEngine(log *logger.Logger) *PermissionEngine {
	pe := &PermissionEngine{
		log:         log.WithComponent("permission-engine"),
		roleMap:     make(map[string][]string),
		customRoles: make(map[string][]string),
	}

	// Bootstrap default system permissions mapping
	pe.roleMap["Administrator"] = []string{
		"view:dashboard", "view:servers", "view:agents", "view:incidents",
		"view:vulnerabilities", "view:intel", "approve:actions", "manage:policies",
		"manage:tenants", "manage:apikeys", "manage:plugins", "manage:backups",
	}

	pe.roleMap["Security Analyst"] = []string{
		"view:dashboard", "view:servers", "view:agents", "view:incidents",
		"view:vulnerabilities", "view:intel",
	}

	pe.roleMap["Incident Responder"] = []string{
		"view:dashboard", "view:incidents", "approve:actions",
	}

	pe.roleMap["Viewer"] = []string{
		"view:dashboard", "view:servers", "view:agents",
	}

	return pe
}

func (pe *PermissionEngine) Authorize(role string, action string) error {
	pe.mu.RLock()
	defer pe.mu.RUnlock()

	// Check standard roles
	if permissions, ok := pe.roleMap[role]; ok {
		for _, perm := range permissions {
			if perm == action {
				return nil
			}
		}
	}

	// Check custom roles
	if permissions, ok := pe.customRoles[role]; ok {
		for _, perm := range permissions {
			if perm == action {
				return nil
			}
		}
	}

	pe.log.Error("RBAC Authorization Blocked", map[string]interface{}{"role": role, "attempted_action": action})
	return errors.New("unauthorized: insufficient privilege scope for this action")
}

func (pe *PermissionEngine) CreateCustomRole(roleName string, permissions []string) {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	pe.customRoles[roleName] = permissions
	pe.log.Info("Custom security role registered", map[string]interface{}{"role": roleName, "permissions": permissions})
}
