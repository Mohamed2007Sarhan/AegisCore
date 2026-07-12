package tests

import (
	"fmt"
	"io/ioutil"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"security-core/internal/communication"
	"security-core/internal/file-analysis"
	"security-core/internal/fleet-management"
	"security-core/internal/incidents"
	"security-core/internal/logger"
	"security-core/internal/models"
	"security-core/internal/policy-manager"
	"security-core/internal/ransomware-response"
	"security-core/internal/recovery-protection"
)

func TestFleetManagementAndResponseScenarios(t *testing.T) {
	log := logger.NewLogger("test-fleet")

	// -----------------------------------------------------------------
	// SCENARIO 1: Multiple Servers Connected
	// -----------------------------------------------------------------
	t.Run("Scenario 1: Connect multiple manual agents", func(t *testing.T) {
		manager := fleet.NewFleetManager(log, true)

		// Verification of manual authorization requirements
		err := manager.RegisterAgent("srv-01", "10.0.0.1", "web-prod-01", false)
		if err == nil {
			t.Error("Expected registration to fail without explicit authorization")
		}

		err = manager.RegisterAgent("srv-01", "10.0.0.1", "web-prod-01", true)
		if err != nil {
			t.Fatalf("Failed to register agent srv-01: %v", err)
		}

		err = manager.RegisterAgent("srv-02", "10.0.0.2", "db-prod-01", true)
		if err != nil {
			t.Fatalf("Failed to register agent srv-02: %v", err)
		}

		agents := manager.GetAgents()
		if len(agents) != 2 {
			t.Errorf("Expected 2 registered agents, got %d", len(agents))
		}

		// Update heartbeats
		success := manager.UpdateHeartbeat("srv-01", 3)
		if !success {
			t.Error("Failed to update heartbeat for active agent srv-01")
		}
	})

	// -----------------------------------------------------------------
	// SCENARIO 2: Single Server Malware Detection
	// -----------------------------------------------------------------
	t.Run("Scenario 2: Isolated malware detection", func(t *testing.T) {
		tracker := incidents.NewTracker(log)
		evt := models.SecurityEvent{
			ID:          "evt-mal-01",
			Source:      "suricata",
			EventType:   "alert",
			Severity:    "high",
			Timestamp:   time.Now(),
			SourceIP:    "185.190.140.22",
			Description: "ET MALWARE Suspicious outbound TLS SNI",
			RawData:     "{}",
		}

		tracker.IngestAlert("srv-01", evt)
		globalIncidents := tracker.GetGlobalIncidents()
		if len(globalIncidents) != 1 {
			t.Fatalf("Expected 1 global incident, got %d", len(globalIncidents))
		}

		if globalIncidents[0].Type != "Isolated Intrusion" {
			t.Errorf("Expected type 'Isolated Intrusion', got '%s'", globalIncidents[0].Type)
		}
	})

	// -----------------------------------------------------------------
	// SCENARIO 3: Coordinated Attack Campaign Across Servers
	// -----------------------------------------------------------------
	t.Run("Scenario 3: Coordinated Campaign detection", func(t *testing.T) {
		tracker := incidents.NewTracker(log)
		evt1 := models.SecurityEvent{
			ID:          "evt-coord-01",
			Source:      "wazuh",
			EventType:   "alert",
			Severity:    "high",
			Timestamp:   time.Now(),
			SourceIP:    "203.0.113.5",
			Description: "sshd: brute force password attempt",
			RawData:     "{}",
		}

		evt2 := models.SecurityEvent{
			ID:          "evt-coord-02",
			Source:      "wazuh",
			EventType:   "alert",
			Severity:    "high",
			Timestamp:   time.Now().Add(1 * time.Second),
			SourceIP:    "203.0.113.5", // Match source IP
			Description: "sshd: brute force password attempt",
			RawData:     "{}",
		}

		// Ingest from different servers
		tracker.IngestAlert("srv-01", evt1)
		tracker.IngestAlert("srv-02", evt2)

		globalIncidents := tracker.GetGlobalIncidents()
		if len(globalIncidents) != 1 {
			t.Fatalf("Expected consolidated campaign incident, got %d", len(globalIncidents))
		}

		inc := globalIncidents[0]
		if inc.Type != "Coordinated Attack Campaign" {
			t.Errorf("Expected upgraded type 'Coordinated Attack Campaign', got '%s'", inc.Type)
		}

		if len(inc.AffectedServers) != 2 {
			t.Errorf("Expected campaign to affect 2 servers, got %v", inc.AffectedServers)
		}
	})

	// -----------------------------------------------------------------
	// SCENARIO 4: Ransomware Behavior Detection
	// -----------------------------------------------------------------
	t.Run("Scenario 4: Ransomware response and freeze", func(t *testing.T) {
		detector := ransomware.NewRansomwareDetector(log)

		// Simulate rapid encrypted writes from a mock process
		pid := 4088
		exePath := filepath.Join(os.TempDir(), "dummy_ransom_payload.exe")
		
		var blocked bool
		var event *models.SecurityEvent

		for i := 0; i < 5; i++ {
			allowed, ev := detector.AuditFileWrite(pid, exePath, fmt.Sprintf("file_%d.enc", i))
			if !allowed {
				blocked = true
				if ev != nil {
					event = ev
				}
				break
			}
		}

		if !blocked {
			t.Error("Expected process execution to be blocked after ransomware write signature")
		}

		if event == nil {
			t.Fatal("Expected ransomware alert event to be generated")
		}

		if event.Severity != "critical" {
			t.Errorf("Expected critical ransomware alert severity, got %s", event.Severity)
		}

		// Assert forensics gathered
		pkg, exists := detector.GetForensics(pid)
		if !exists {
			t.Fatal("Expected forensic package to be captured")
		}

		if len(pkg.BehaviorLogs) == 0 {
			t.Error("Expected behavior logs in forensic package")
		}
	})

	// -----------------------------------------------------------------
	// Scenario 5: Secure TLS Communication Channels
	// -----------------------------------------------------------------
	t.Run("Scenario 5: TLS channel setup and key rotation", func(t *testing.T) {
		channel := communication.NewTLSChannel(log)
		cfg := communication.MockTLSConfig("srv-01")
		if cfg.ServerName != "srv-01" {
			t.Errorf("Expected target server srv-01, got %s", cfg.ServerName)
		}

		// Mock client connection using net.Pipe
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()

		err := channel.EstablishChannel("srv-01", serverConn)
		if err != nil {
			t.Fatalf("Failed to establish TLS channel: %v", err)
		}

		key1 := channel.RotateSessionKey("srv-01")
		if key1 == "" {
			t.Fatal("Expected rotated session key string")
		}

		go func() {
			buf := make([]byte, 1024)
			_, _ = clientConn.Read(buf)
		}()

		err = channel.SendSecureMessage("srv-01", "heartbeat: healthy")
		if err != nil {
			t.Errorf("Failed to send secure TLS message: %v", err)
		}
	})

	// -----------------------------------------------------------------
	// Scenario 6: Central Policy Manager Deployments
	// -----------------------------------------------------------------
	t.Run("Scenario 6: Central policy rules distribution", func(t *testing.T) {
		pManager := policy_manager.NewPolicyManager(log)
		rule := pManager.AddRule("block_ip", "203.0.113.5", "admin")

		pManager.DeployPolicy(rule.ID, []string{"srv-01", "srv-02"})
		deployments := pManager.GetDeployments(rule.ID)
		if len(deployments) != 2 {
			t.Errorf("Expected policy deployments to 2 servers, got %d", len(deployments))
		}

		pManager.AcknowledgePolicy(rule.ID, "srv-01", true)
		deployments = pManager.GetDeployments(rule.ID)
		if deployments["srv-01"] != "active" {
			t.Errorf("Expected active status on srv-01, got %s", deployments["srv-01"])
		}
	})

	// -----------------------------------------------------------------
	// Scenario 7: Recovery Protection Profile Allocations
	// -----------------------------------------------------------------
	t.Run("Scenario 7: Enable isolated recovery account", func(t *testing.T) {
		recManager := recovery_protection.NewRecoveryManager(log)
		p, err := recManager.EnableRecoveryProfile("emergency_admin", "")
		if err != nil {
			t.Fatalf("Failed to enable recovery profile: %v", err)
		}
		defer os.RemoveAll(p.RootDir)

		if p.AccountName != "emergency_admin" {
			t.Errorf("Expected name emergency_admin, got %s", p.AccountName)
		}

		if !p.Enabled {
			t.Error("Expected profile to be active")
		}

		recManager.DisableRecoveryProfile("emergency_admin")
		p = recManager.GetProfile("emergency_admin")
		if p.Enabled {
			t.Error("Expected profile to be disabled")
		}
	})

	// -----------------------------------------------------------------
	// Scenario 8: File Analysis Pipeline static checking
	// -----------------------------------------------------------------
	t.Run("Scenario 8: Static file analyzer", func(t *testing.T) {
		pipeline := file_analysis.NewPipeline(log)

		tempFile, err := ioutil.TempFile("", "malware_signature_*.exe")
		if err != nil {
			t.Fatalf("Failed to create temp binary: %v", err)
		}
		defer os.Remove(tempFile.Name())
		_ = tempFile.Close()

		report, err := pipeline.Analyze(tempFile.Name())
		if err != nil {
			t.Fatalf("Failed to analyze file: %v", err)
		}

		if report.RiskScore < 8 {
			t.Errorf("Expected high risk score for malware signature exe, got %d", report.RiskScore)
		}
	})
}
