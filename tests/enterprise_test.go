package tests

import (
	"fmt"
	"io/ioutil"
	"os"
	"path/filepath"
	"testing"
	"time"

	"security-core/internal/disaster-recovery"
	"security-core/internal/distributed"
	"security-core/internal/enterprise"
	"security-core/internal/high-availability"
	"security-core/internal/logger"
	"security-core/internal/performance"
	"security-core/internal/platform-monitoring"
)

func TestEnterpriseArchitectureAndHighAvailability(t *testing.T) {
	log := logger.NewLogger("test-enterprise")

	// -----------------------------------------------------------------
	// Scenario 1: Node failure and failover leader election
	// -----------------------------------------------------------------
	t.Run("Scenario 1: High Availability failover loop", func(t *testing.T) {
		haSec := high_availability.NewHAController(log, "node-backup-02", "secondary")

		// Active peer heartbeat registered
		haSec.ReceivePeerHeartbeat()
		role, status := haSec.GetStatus()
		if role != "secondary" || status != "active" {
			t.Errorf("Expected role 'secondary' and status 'active', got role='%s', status='%s'", role, status)
		}

		// Simulate peer heartbeat timeout
		time.Sleep(2100 * time.Millisecond) // HA timeout: 2 seconds
		promoted := haSec.CheckFailover()
		if !promoted {
			t.Error("Expected HA failover check to promote secondary node")
		}

		role, status = haSec.GetStatus()
		if role != "primary" || status != "failed" {
			t.Errorf("Expected promoted role 'primary' and failed peer status, got role='%s', status='%s'", role, status)
		}
	})

	// -----------------------------------------------------------------
	// Scenario 2: 1,000 agents scaling and policy grouping
	// -----------------------------------------------------------------
	t.Run("Scenario 2: Scale agent group policy distribution", func(t *testing.T) {
		clManager := enterprise.NewClusterManager(log)

		// Register 1,000 agents divided into groups
		for i := 1; i <= 1000; i++ {
			group := "development"
			if i <= 400 {
				group = "production"
			}
			clManager.RegisterAgentNode(
				fmt.Sprintf("agent-%04d", i),
				group,
				fmt.Sprintf("10.10.0.%d", i%254),
			)
		}

		agents := clManager.GetAgents()
		if len(agents) != 1000 {
			t.Fatalf("Expected 1000 registered agents, got %d", len(agents))
		}

		// Deploy policy to production group
		deployed := clManager.AssignGroupPolicy("production", "strict_hardening_v3")
		if deployed != 400 {
			t.Errorf("Expected policy applied to 400 production agents, got %d", deployed)
		}
	})

	// -----------------------------------------------------------------
	// Scenario 3: Backpressure events queue limit
	// -----------------------------------------------------------------
	t.Run("Scenario 3: Backpressure queue throttling", func(t *testing.T) {
		perf := performance.NewBackpressureManager(log, 5) // queue limit: 5

		// Fill queue
		for i := 0; i < 5; i++ {
			success := perf.IngestEvent("critical")
			if !success {
				t.Fatalf("Expected successful critical event ingestion at index %d", i)
			}
		}

		// Try ingesting low/medium severity event under saturation
		ingestedLow := perf.IngestEvent("low")
		if ingestedLow {
			t.Error("Expected low severity event to be dropped under queue saturation")
		}

		// Try ingesting critical event under saturation (should bypass and be allowed)
		ingestedCritical := perf.IngestEvent("critical")
		if !ingestedCritical {
			t.Error("Expected critical event to bypass backpressure throttling and be allowed")
		}
	})

	// -----------------------------------------------------------------
	// Scenario 4: Distributed deduplication claims
	// -----------------------------------------------------------------
	t.Run("Scenario 4: Distributed core claims deduplication", func(t *testing.T) {
		dist := distributed.NewDistributedCore(log)

		success := dist.ClaimEvent("evt-999", "node-01")
		if !success {
			t.Error("Expected first claim to succeed")
		}

		retry := dist.ClaimEvent("evt-999", "node-02")
		if retry {
			t.Error("Expected redundant claim from node-02 to be rejected")
		}
	})

	// -----------------------------------------------------------------
	// Scenario 5: Disaster Recovery backup & restore
	// -----------------------------------------------------------------
	t.Run("Scenario 5: Disaster Recovery backup integrity", func(t *testing.T) {
		dr := disaster_recovery.NewDRManager(log)
		tempDir, _ := ioutil.TempDir("", "dr_recovery_*")
		defer os.RemoveAll(tempDir)
		backupFile := filepath.Join(tempDir, "state_snapshot.json")

		err := dr.BackupState(backupFile, 12, 45, 1000)
		if err != nil {
			t.Fatalf("Failed to create DR snapshot: %v", err)
		}

		bp, err := dr.RestoreState(backupFile)
		if err != nil {
			t.Fatalf("Failed to restore DR snapshot: %v", err)
		}

		if bp.PoliciesCount != 12 || bp.IncidentsCount != 45 {
			t.Errorf("DR metrics mismatch. Got policies=%d, incidents=%d", bp.PoliciesCount, bp.IncidentsCount)
		}
	})

	// -----------------------------------------------------------------
	// Scenario 6: System resource monitoring and Health Score
	// -----------------------------------------------------------------
	t.Run("Scenario 6: Platform Health Score calculations", func(t *testing.T) {
		plat := platform_monitoring.NewMonitor(log)

		metrics := plat.ComputeHealthScore(15.4, 2048.5, 100, 0)
		if metrics.HealthScore != 100 {
			t.Errorf("Expected 100 health score for normal metrics, got %d", metrics.HealthScore)
		}

		degraded := plat.ComputeHealthScore(90.0, 9000.0, 0, 600)
		if degraded.HealthScore >= 60 {
			t.Errorf("Expected degraded health score under critical conditions, got %d", degraded.HealthScore)
		}
	})
}
