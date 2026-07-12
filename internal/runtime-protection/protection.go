package runtimeprotection

import (
	"regexp"
	"strings"
	"sync"

	"security-core/internal/logger"
)

type AttackStats struct {
	SQLiCount int `json:"sqli_count"`
	XSSCount  int `json:"xss_count"`
	XXECount  int `json:"xxe_count"`
	CmdICount int `json:"cmdi_count"`
	TotalBlocks int `json:"total_blocks"`
}

type WAFProtection struct {
	mu          sync.RWMutex
	log         *logger.Logger
	stats       AttackStats
	sqliRegex   *regexp.Regexp
	xssRegex    *regexp.Regexp
	xxeRegex    *regexp.Regexp
	cmdiRegex   *regexp.Regexp
}

func NewWAFProtection(log *logger.Logger) *WAFProtection {
	return &WAFProtection{
		log:       log.WithComponent("waf-runtime-protection"),
		sqliRegex: regexp.MustCompile(`(?i)(UNION SELECT|SELECT.*FROM|INSERT INTO|UPDATE.*SET|DELETE FROM|' OR '1'='1)`),
		xssRegex:  regexp.MustCompile(`(?i)(<script>|javascript:|onerror=|onload=|<iframe>|alert\()`),
		xxeRegex:  regexp.MustCompile(`(?i)(<!ENTITY|SYSTEM.*file://|SYSTEM.*http://)`),
		cmdiRegex: regexp.MustCompile(`(?i)(/bin/sh|/bin/bash|cmd\.exe|powershell|wget|curl.*\|sh)`),
	}
}

func (wp *WAFProtection) AnalyzePayload(uri, method, body string) (bool, string, int) {
	wp.mu.Lock()
	defer wp.mu.Unlock()

	// Check SQL Injection
	if wp.sqliRegex.MatchString(uri) || wp.sqliRegex.MatchString(body) {
		wp.stats.SQLiCount++
		wp.stats.TotalBlocks++
		wp.log.Warn("WAF Blocked SQL Injection attempt", map[string]interface{}{"uri": uri, "method": method})
		return true, "SQL Injection Blocked", 9
	}

	// Check XSS
	if wp.xssRegex.MatchString(uri) || wp.xssRegex.MatchString(body) {
		wp.stats.XSSCount++
		wp.stats.TotalBlocks++
		wp.log.Warn("WAF Blocked Cross-Site Scripting (XSS) attempt", map[string]interface{}{"uri": uri, "method": method})
		return true, "Cross-Site Scripting Blocked", 8
	}

	// Check XXE
	if wp.xxeRegex.MatchString(body) {
		wp.stats.XXECount++
		wp.stats.TotalBlocks++
		wp.log.Warn("WAF Blocked XML External Entity (XXE) exploit", map[string]interface{}{"method": method})
		return true, "XML External Entity Blocked", 9
	}

	// Check Command Injection
	if wp.cmdiRegex.MatchString(uri) || wp.cmdiRegex.MatchString(body) {
		wp.stats.CmdICount++
		wp.stats.TotalBlocks++
		wp.log.Warn("WAF Blocked Command Injection exploit payload", map[string]interface{}{"uri": uri})
		return true, "Command Injection Blocked", 10
	}

	// Behavioral heuristic check (e.g. access to sensitive files /etc/passwd or win.ini)
	if strings.Contains(uri, "/etc/passwd") || strings.Contains(uri, "win.ini") || strings.Contains(uri, "..%2f") {
		wp.stats.TotalBlocks++
		wp.log.Warn("WAF Blocked Directory Traversal behavioral anomaly", map[string]interface{}{"uri": uri})
		return true, "Directory Traversal Blocked", 9
	}

	return false, "Allowed", 0
}

func (wp *WAFProtection) GetStats() AttackStats {
	wp.mu.RLock()
	defer wp.mu.RUnlock()
	return wp.stats
}
