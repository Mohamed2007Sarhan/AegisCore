package compliance

import (
	"sync"
	"time"

	"security-core/internal/logger"
)

type ComplianceReport struct {
	Standard    string    `json:"standard"` // ISO-27001, SOC-2
	Status      string    `json:"status"`   // compliant, warning
	AuditedAt   time.Time `json:"audited_at"`
	Controls    []string  `json:"controls_verified"`
	AuditLogCount int     `json:"audit_log_count"`
}

type Compiler struct {
	mu  sync.Mutex
	log *logger.Logger
}

func NewCompiler(log *logger.Logger) *Compiler {
	return &Compiler{
		log: log.WithComponent("compliance-audit-compiler"),
	}
}

// CompileISO27001 evaluates current controls against Access Control (A.9) and Operations Security (A.12) metrics.
func (c *Compiler) CompileISO27001(hasZeroTrust bool, integrityCheck bool, logCount int) ComplianceReport {
	c.mu.Lock()
	defer c.mu.Unlock()

	status := "compliant"
	var controls []string

	if hasZeroTrust {
		controls = append(controls, "Control A.9.1: Access Control Policy Enforced (Zero Trust Service Tokens)")
	} else {
		status = "warning"
	}

	if integrityCheck {
		controls = append(controls, "Control A.12.1.2: Change Management & Configuration Integrity Verified")
	} else {
		status = "warning"
	}

	return ComplianceReport{
		Standard:      "ISO 27001",
		Status:        status,
		AuditedAt:     time.Now(),
		Controls:      controls,
		AuditLogCount: logCount,
	}
}

// CompileSOC2 verifies Security and Confidentiality Trust Services Criteria.
func (c *Compiler) CompileSOC2(hasAIGuard bool, auditEnabled bool) ComplianceReport {
	c.mu.Lock()
	defer c.mu.Unlock()

	status := "compliant"
	var controls []string

	if hasAIGuard {
		controls = append(controls, "CC6.1: Logical Access Controls Enforced (AI Guard Input Audits)")
	} else {
		status = "warning"
	}

	if auditEnabled {
		controls = append(controls, "CC6.3: Administrative Actions Logging Audited")
	} else {
		status = "warning"
	}

	return ComplianceReport{
		Standard:      "SOC 2 Type II",
		Status:        status,
		AuditedAt:     time.Now(),
		Controls:      controls,
		AuditLogCount: 150, // Mock audit event entries count
	}
}
