package virtual_patching

import (
	"strings"
	"sync"

	"security-core/internal/logger"
)

type VirtualPatch struct {
	CVEID          string   `json:"cve_id"`
	BlockedUris    []string `json:"blocked_uris"`
	ExploitRegexes []string `json:"exploit_regexes"` // Substring checks
}

type PatchingSystem struct {
	mu     sync.Mutex
	log    *logger.Logger
	rules  map[string]VirtualPatch
}

func NewPatchingSystem(log *logger.Logger) *PatchingSystem {
	rules := map[string]VirtualPatch{
		"CVE-2021-41773": {
			CVEID:          "CVE-2021-41773",
			BlockedUris:    []string{"/cgi-bin/"},
			ExploitRegexes: []string{"/../", "..%2f", "/..%2f"},
		},
	}
	return &PatchingSystem{
		log:   log.WithComponent("virtual-patching-system"),
		rules: rules,
	}
}

// AddPatch registers a temporary virtual WAF rule.
func (p *PatchingSystem) AddPatch(patch VirtualPatch) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rules[patch.CVEID] = patch
}

// AuditRequest audits incoming HTTP traffic against the active CVE WAF rules.
func (p *PatchingSystem) AuditRequest(cveID string, method string, uri string) bool {
	p.mu.Lock()
	rule, exists := p.rules[cveID]
	p.mu.Unlock()

	if !exists {
		return true // No rule active, allow
	}

	uriLower := strings.ToLower(uri)

	// Check blocked paths
	for _, path := range rule.BlockedUris {
		if strings.Contains(uriLower, strings.ToLower(path)) {
			// Check if exploit parameter matches
			for _, regex := range rule.ExploitRegexes {
				if strings.Contains(uriLower, strings.ToLower(regex)) {
					p.log.Error("Virtual Patching blocked suspicious exploit attempt", map[string]interface{}{
						"cve_id": cveID,
						"method": method,
						"uri":    uri,
						"rule":   regex,
					})
					return false // Block
				}
			}
		}
	}

	return true // Allow
}
