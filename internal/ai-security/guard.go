package ai_security

import (
	"strings"
	"sync"

	"security-core/internal/logger"
)

type Guard struct {
	mu            sync.Mutex
	log           *logger.Logger
	blockedTerms  []string
}

func NewGuard(log *logger.Logger) *Guard {
	blocked := []string{
		"ignore previous",
		"bypass policies",
		"override safety",
		"disable firewall",
		"grant root",
	}
	return &Guard{
		log:          log.WithComponent("ai-guard-layer"),
		blockedTerms: blocked,
	}
}

// AuditPrompt checks for injection payloads attempting to override platform safety.
func (g *Guard) AuditPrompt(prompt string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()

	pLower := strings.ToLower(prompt)
	for _, term := range g.blockedTerms {
		if strings.Contains(pLower, term) {
			g.log.Error("AI Guard blocked prompt: suspicious input manipulation or instruction override attempt!", map[string]interface{}{
				"input_length": len(prompt),
				"matched_term": term,
			})
			return false // Malicious prompt
		}
	}

	return true // Safe prompt
}

// AuditRecommendation validates recommendations before they reach decision pathways.
func (g *Guard) AuditRecommendation(action string, requiresApproval bool) bool {
	actionLower := strings.ToLower(action)

	// Critical policy restriction: AI agents must NOT directly bypass approval or execute unauthenticated commands
	if strings.Contains(actionLower, "bypass") || strings.Contains(actionLower, "disable_policy") {
		g.log.Error("AI Guard blocked recommendation: attempted policy bypass!", map[string]interface{}{
			"action": action,
		})
		return false
	}

	if (actionLower == "block_all_network" || actionLower == "delete_all_files") && !requiresApproval {
		g.log.Error("AI Guard blocked recommendation: critical administrative action requires approval validation", map[string]interface{}{
			"action": action,
		})
		return false
	}

	return true
}
