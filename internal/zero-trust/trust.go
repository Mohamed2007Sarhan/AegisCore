package zero_trust

import (
	"strings"
	"sync"

	"security-core/internal/logger"
)

type TokenDetails struct {
	Component string   `json:"component"`
	Scope     []string `json:"scope"` // read:events, write:policies, execute:rollback
}

type ZeroTrustVerifier struct {
	mu           sync.Mutex
	log          *logger.Logger
	validTokens  map[string]TokenDetails
}

func NewVerifier(log *logger.Logger) *ZeroTrustVerifier {
	tokens := map[string]TokenDetails{
		"token-corr-99": {
			Component: "correlation-engine",
			Scope:     []string{"read:events", "write:incidents"},
		},
		"token-policy-11": {
			Component: "policy-manager",
			Scope:     []string{"write:policies", "deploy:policies"},
		},
		"token-agent-coor": {
			Component: "agent-coordinator",
			Scope:     []string{"read:events", "write:decisions"},
		},
	}
	return &ZeroTrustVerifier{
		log:         log.WithComponent("zero-trust-verifier"),
		validTokens: tokens,
	}
}

// VerifyRequest asserts that the calling component has authorization to execute the target action scope.
func (z *ZeroTrustVerifier) VerifyRequest(token string, component string, action string) bool {
	z.mu.Lock()
	details, exists := z.validTokens[token]
	z.mu.Unlock()

	if !exists {
		z.log.Error("Zero Trust access blocked: invalid service authentication token key!", map[string]interface{}{
			"caller": component,
		})
		return false
	}

	if details.Component != component {
		z.log.Error("Zero Trust access blocked: token component identity mismatch!", map[string]interface{}{
			"token_owner": details.Component,
			"claimant":    component,
		})
		return false
	}

	// Verify action scope
	allowed := false
	for _, sc := range details.Scope {
		if sc == action || sc == "*:*" {
			allowed = true
			break
		}
	}

	if !allowed {
		z.log.Error("Zero Trust access blocked: insufficient scope permissions!", map[string]interface{}{
			"component": component,
			"action":    action,
			"scopes":    strings.Join(details.Scope, ", "),
		})
		return false
	}

	return true
}
