package tests

import (
	"testing"

	"security-core/internal/logger"
	"security-core/internal/update-manager"
	"security-core/internal/agent-manager"
	"security-core/internal/runtime-protection"
)

func TestOneClickUpdateSignatureAndRollback(t *testing.T) {
	log := logger.NewLogger("test-hardening")
	um := updatemanager.NewUpdateManager(log)

	// Case 1: Untrusted Signature block
	err := um.TriggerOneClickUpdate("untrusted-sig", "clean")
	if err == nil {
		t.Error("Expected update request with untrusted signature to be rejected, got nil error")
	}

	// Case 2: Clean verified update signature path
	err = um.TriggerOneClickUpdate("valid-aegis-signature", "clean")
	if err != nil {
		t.Errorf("Expected signature path to apply successfully, got error: %s", err.Error())
	}

	// Case 3: Failed update package integrity -> Rollback check
	err = um.TriggerOneClickUpdate("valid-aegis-signature", "corrupted")
	if err == nil {
		t.Error("Expected corrupted package status check to fail, got nil error")
	}

	// Verify rollback status task state is recorded
	history := um.GetUpdateHistory()
	rolledBackFound := false
	for _, task := range history {
		if task.Status == "rolled_back" {
			rolledBackFound = true
			break
		}
	}
	if !rolledBackFound {
		t.Error("Expected rollback operation status log 'rolled_back' inside update history logs")
	}
}

func TestAgentManagerPermissionPolicies(t *testing.T) {
	log := logger.NewLogger("test-hardening")
	am := agentmanager.NewAgentManager(log)

	// Case 1: Analysis Only policy check
	err := am.ConfigureAgentPolicy("threat-hunter", "analysis_only")
	if err != nil {
		t.Errorf("Failed to configure policy: %v", err)
	}

	decision, err := am.VerifyDecision("threat-hunter", "read_logs")
	if err != nil {
		t.Errorf("Expected policy check execution path success, got: %s", err.Error())
	}
	if decision != "recommend_only" {
		t.Errorf("Expected analysis_only policy redirect to recommend_only status, got: %s", decision)
	}

	// Case 2: Sandbox First verification redirect check
	err = am.ConfigureAgentPolicy("malware-analyst", "sandbox_first")
	if err != nil {
		t.Errorf("Failed to configure policy: %v", err)
	}

	decision, err = am.VerifyDecision("malware-analyst", "quarantine_process")
	if err != nil {
		t.Errorf("Expected decision path success, got: %s", err.Error())
	}
	if decision != "sandbox_verification" {
		t.Errorf("Expected sandbox redirect, got: %s", decision)
	}
}

func TestRuntimeWAFInjectionFiltering(t *testing.T) {
	log := logger.NewLogger("test-hardening")
	wp := runtimeprotection.NewWAFProtection(log)

	// Case 1: SQL Injection block detection
	blocked, reason, score := wp.AnalyzePayload("/api/vulnerabilities?id=1 UNION SELECT username, password FROM users", "GET", "")
	if !blocked {
		t.Error("Expected SQL Injection UNION select statement payload to be blocked")
	}
	if score < 8 {
		t.Errorf("Expected SQL Injection risk score to be high, got: %d", score)
	}
	if reason != "SQL Injection Blocked" {
		t.Errorf("Expected SQLi block reason, got: %s", reason)
	}

	// Case 2: Directory Traversal heuristic block detection
	blocked, reason, score = wp.AnalyzePayload("/static/images/..%2f..%2fetc/passwd", "GET", "")
	if !blocked {
		t.Error("Expected traversal slash dots path to be blocked")
	}
	if reason != "Directory Traversal Blocked" {
		t.Errorf("Expected Directory Traversal block reason, got: %s", reason)
	}
}
