package mitigation

import (
	"fmt"
	"sync"
	"time"

	"security-core/internal/decision"
	"security-core/internal/logger"
	"security-core/internal/policy"
)

type MitigationPlan struct {
	ID               string            `json:"id"`
	CVEID            string            `json:"cve_id"`
	ServiceName      string            `json:"service_name"`
	CalculatedRisk   int               `json:"calculated_risk"`
	Action           string            `json:"action"` // block_port_public, limit_internal_ips, increase_monitoring
	RequiresApproval bool              `json:"requires_approval"`
	Status           string            `json:"status"` // pending, approved, applied
	Timestamp        time.Time         `json:"timestamp"`
}

type Engine struct {
	mu           sync.Mutex
	log          *logger.Logger
	policyEngine *policy.PolicyEngine
	plans        map[string]MitigationPlan
}

func NewEngine(log *logger.Logger) *Engine {
	return &Engine{
		log:          log.WithComponent("cve-mitigation-engine"),
		policyEngine: policy.NewPolicyEngine(),
		plans:        make(map[string]MitigationPlan),
	}
}

// AssessAndCreatePlan evaluates a matched vulnerability to draft mitigation actions.
func (e *Engine) AssessAndCreatePlan(cveID string, serviceName string, risk int, exposure string) MitigationPlan {
	e.mu.Lock()
	defer e.mu.Unlock()

	action := "increase_monitoring"
	if exposure == "public" && risk >= 7 {
		action = "limit_internal_ips"
	} else if risk >= 5 {
		action = "block_port_public"
	}

	// Safe Automated Response check:
	// Auto-mitigate allowed only when Risk is Critical (>=8), Impact is Low, and Rollback is available
	requiresApproval := true
	status := "pending"

	if risk >= 8 && action == "limit_internal_ips" {
		// Simulate low impact / rollback capability
		requiresApproval = false
		status = "applied"
	}

	plan := MitigationPlan{
		ID:               fmt.Sprintf("mit-%d", time.Now().UnixNano()),
		CVEID:            cveID,
		ServiceName:      serviceName,
		CalculatedRisk:   risk,
		Action:           action,
		RequiresApproval: requiresApproval,
		Status:           status,
		Timestamp:        time.Now(),
	}

	e.plans[plan.ID] = plan

	e.log.Warn("Evaluated matched vulnerability and registered mitigation plan", map[string]interface{}{
		"plan_id":           plan.ID,
		"cve_id":            cveID,
		"service":           serviceName,
		"risk":              risk,
		"action":            action,
		"requires_approval": requiresApproval,
		"status":            status,
	})

	return plan
}

// ConvertToDecision maps mitigation rule to decision recommendations.
func (e *Engine) ConvertToDecision(plan MitigationPlan) decision.Decision {
	status := "pending"
	if !plan.RequiresApproval {
		status = "approved"
	}
	return decision.Decision{
		ID:               plan.ID,
		Action:           plan.Action,
		Risk:             plan.CalculatedRisk,
		Reason:           fmt.Sprintf("Vulnerability mitigation plan for service %s matching %s", plan.ServiceName, plan.CVEID),
		RequiresApproval: plan.RequiresApproval,
		Status:           status,
		Timestamp:        plan.Timestamp,
	}
}

func (e *Engine) GetPlans() []MitigationPlan {
	e.mu.Lock()
	defer e.mu.Unlock()

	list := make([]MitigationPlan, 0, len(e.plans))
	for _, p := range e.plans {
		list = append(list, p)
	}
	return list
}
