package tests

import (
	"context"
	"fmt"
	"testing"
	"time"

	"security-core/internal/agents"
	"security-core/internal/correlation"
	"security-core/internal/decision"
	"security-core/internal/eventbus"
	"security-core/internal/logger"
	"security-core/internal/models"
	"security-core/internal/policy"
	"security-core/internal/risk"
)

func TestIntelligencePipelineSimulations(t *testing.T) {
	// Initialize core engines
	log := logger.NewLogger("test-sim")
	bus := eventbus.NewLocalEventBus(100)
	riskEng := risk.NewRiskEngine()
	decisionEng := decision.NewEngine()
	policyEng := policy.NewPolicyEngine()
	coordinator := agents.NewAgentCoordinator(log, bus)

	correlator := correlation.NewCorrelationEngine(log, bus, 1*time.Minute)
	
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go correlator.Start(ctx)
	time.Sleep(100 * time.Millisecond) // Allow correlator goroutine to subscribe to the bus

	// Background Dispatcher Loop
	go func() {
		dispatched := make(map[string]bool)
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
				incidents := correlator.GetIncidents()
				for _, inc := range incidents {
					if !dispatched[inc.ID] {
						dispatched[inc.ID] = true
						
						go func(incident correlation.Incident) {
							coordinator.DispatchIncident(ctx, incident.ID, incident.Evidence)
							
							action := "collect_evidence"
							if incident.RiskScore >= 8 {
								action = "block_ip"
							} else if incident.RiskScore >= 6 {
								action = "isolate_host" // Dangerous action!
							}
							
							rawDec := decision.Decision{
								ID:        fmt.Sprintf("dec-%s", incident.ID),
								Action:    action,
								Risk:      incident.RiskScore,
								Reason:    fmt.Sprintf("Remediation recommendation for incident %s", incident.ID),
								Timestamp: time.Now(),
							}
							
							validated := policyEng.Validate(rawDec, "high")
							decisionEng.AddDecision(validated)
						}(inc)
					}
				}
			}
		}
	}()

	// -----------------------------------------------------------------
	// SCENARIO 1: SSH Brute Force Simulation
	// -----------------------------------------------------------------
	t.Run("Scenario 1: SSH Brute Force", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			evt := models.SecurityEvent{
				ID:          fmt.Sprintf("evt-ssh-%d", i),
				Source:      "wazuh",
				EventType:   "alert",
				Severity:    "medium",
				Timestamp:   time.Now(),
				SourceIP:    "192.168.1.99",
				Description: "sshd: Failed password for invalid user admin",
				Metadata:    map[string]interface{}{"rule_id": "5710", "agent_name": "db-server", "dstuser": "admin"},
				RawData:     "{}",
			}
			bus.Publish(evt)
		}

		var incidents []correlation.Incident
		for attempt := 0; attempt < 30; attempt++ {
			incidents = correlator.GetIncidents()
			if len(incidents) > 0 {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}

		if len(incidents) == 0 {
			t.Fatal("Expected an incident to be generated for SSH brute force")
		}

		sshIncident := incidents[0]
		if sshIncident.RiskScore < 4 {
			t.Errorf("Expected elevated risk score for brute force, got %d", sshIncident.RiskScore)
		}
	})

	// -----------------------------------------------------------------
	// SCENARIO 2: Privilege Escalation Simulation (Human Approval Gate Check)
	// -----------------------------------------------------------------
	t.Run("Scenario 2: Privilege Escalation", func(t *testing.T) {
		evt := models.SecurityEvent{
			ID:          "evt-priv-esc",
			Source:      "wazuh",
			EventType:   "alert",
			Severity:    "critical",
			Timestamp:   time.Now(),
			SourceIP:    "192.168.1.99",
			Description: "sshd: Privilege escalation: root user access obtained",
			Metadata:    map[string]interface{}{"rule_id": "5715", "agent_name": "db-server"},
			RawData:     "{}",
		}

		// Calculate direct risk
		score := riskEng.Calculate([]models.SecurityEvent{evt}, "db-server")
		if score.Score < 8 {
			t.Errorf("Expected high risk score for privilege escalation, got %d", score.Score)
		}

		rawDec := decision.Decision{
			ID:     "dec-priv-esc",
			Action: "isolate_host",
			Risk:   score.Score,
			Reason: "System compromise",
		}

		validated := policyEng.Validate(rawDec, score.Confidence)
		if !validated.RequiresApproval {
			t.Error("Expected isolate_host policy check to require human approval")
		}
		if validated.Status != "pending" {
			t.Errorf("Expected status to be pending, got %s", validated.Status)
		}
	})
}
