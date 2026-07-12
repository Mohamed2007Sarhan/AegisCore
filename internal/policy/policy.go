package policy

import (
	"security-core/internal/decision"
)

type PolicyEngine struct{}

func NewPolicyEngine() *PolicyEngine {
	return &PolicyEngine{}
}

// Validate checks a recommended decision against platform policy controls.
func (p *PolicyEngine) Validate(d decision.Decision, confidence string) decision.Decision {
	// Rule 1: High risk events require human approval
	if d.Risk >= 9 && (confidence == "high" || confidence == "medium") {
		d.RequiresApproval = true
		d.Status = "pending"
		return d
	}

	// Rule 2: Dangerous actions always require human approval
	if d.Action == "isolate_host" || d.Action == "disable_account" {
		d.RequiresApproval = true
		d.Status = "pending"
		return d
	}

	// Rule 3: Low risk alerts are automatically logged only
	if d.Risk <= 3 {
		d.RequiresApproval = false
		d.Status = "logged"
		return d
	}

	// Default state for standard actions
	d.RequiresApproval = true
	d.Status = "pending"
	return d
}
