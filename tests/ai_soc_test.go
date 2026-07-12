package tests

import (
	"strings"
	"testing"

	"security-core/internal/agent-orchestrator"
	"security-core/internal/ai-soc"
	"security-core/internal/investigation"
	"security-core/internal/knowledge-graph"
	"security-core/internal/logger"
	"security-core/internal/prediction"
	"security-core/internal/reasoning"
	"security-core/internal/security-memory"
	"security-core/internal/threat-hunting"
)

func TestAISecurityIntelligencePipeline(t *testing.T) {
	log := logger.NewLogger("test-ai-soc")

	// Initialize all Phase 8 engines
	orch := agent_orchestrator.NewOrchestrator(log)
	team := ai_soc.NewSOCTeam(log, orch)
	reasonEng := reasoning.NewEngine(log)
	hunter := threat_hunting.NewEngine(log)
	investig := investigation.NewInvestigator(log)
	memory := security_memory.NewMemoryStore(log)
	graph := knowledge_graph.NewGraph(log)
	predict := prediction.NewEngine(log)

	// -----------------------------------------------------------------
	// Scenario 1: Multi-stage attack collaboration
	// -----------------------------------------------------------------
	t.Run("Scenario 1: Multi-stage attack collaborative analysis", func(t *testing.T) {
		incidentID := "inc-multi-stage-99"
		description := "SSH brute force attempts matching unusual incoming traffic with admin sudo privilege escalation"

		verdict := team.AnalyzeIncident(incidentID, description, "wazuh", "prod-web-server")
		if verdict == "" {
			t.Fatal("Expected consolidated SOC team verdict, got empty string")
		}

		if !strings.Contains(verdict, "Verdict: high") && !strings.Contains(verdict, "Verdict: critical") {
			t.Errorf("Expected consolidated threat severity to be high or critical, got: %s", verdict)
		}

		opinions := orch.GetOpinions(incidentID)
		if len(opinions) < 3 {
			t.Errorf("Expected at least 3 agent opinions registered on incident bus, got %d", len(opinions))
		}
	})

	// -----------------------------------------------------------------
	// Scenario 2: Unknown malware sandbox logs
	// -----------------------------------------------------------------
	t.Run("Scenario 2: Sandbox logs and timeline investigation", func(t *testing.T) {
		incidentID := "inc-malware-88"
		description := "Sandbox behavior logs show rapid file encryption attempts with .locked extensions"

		// Reconstruct timeline
		report := investig.Investigate(incidentID, description, "prod-db-server")
		if report.RootCause == "" {
			t.Fatal("Expected Root Cause to be determined during investigation")
		}

		if len(report.Timeline) != 3 {
			t.Errorf("Expected 3 timeline steps (Initial Access -> Execution -> Impact), got %d", len(report.Timeline))
		}

		// Reasoning Engine explanation
		explanation := reasonEng.GenerateExplanation("Ransomware", description, 9.8, "public", []string{"Syslog: PID 4501 encrypted file_1.locked"})
		if explanation.ThreatLevel != "critical" {
			t.Errorf("Expected critical threat level for ransomware, got %s", explanation.ThreatLevel)
		}

		// Save to long-term memory
		mem := memory.SaveMemory("incident", "Ransomware outbreak on database server isolated automatically")
		if mem.ID == "" {
			t.Error("Expected memory record to be registered")
		}

		// Add relationship to knowledge graph
		graph.AddNode(knowledge_graph.Node{ID: "mal-c2-domain", Type: "threat", Name: "C2 Domain payload-server.cc"})
		graph.AddEdge("srv-01", "mal-c2-domain", "targets")
	})

	// -----------------------------------------------------------------
	// Scenario 3: New CVE exploitation prediction
	// -----------------------------------------------------------------
	t.Run("Scenario 3: CVE exploitation prediction WAF prevenir", func(t *testing.T) {
		// Run threat hunt on logs
		logs := []string{"unauthorized sudo privilege attempt detected on root group"}
		hunts := hunter.ConductThreatHunt(logs)
		if len(hunts) != 1 {
			t.Fatalf("Expected 1 threat hunt MITRE ATT&CK match, got %d", len(hunts))
		}
		if hunts[0].MITREID != "T1068" {
			t.Errorf("Expected MITRE ID T1068 for privilege escalation, got %s", hunts[0].MITREID)
		}

		// Predict future exploitation
		pred := predict.PredictExploitation("srv-01", "CVE-2026-1182", "public", true)
		if pred.ExploitationProbability < 0.70 {
			t.Errorf("Expected public exposed active exploit to have probability >= 0.70, got %.2f", pred.ExploitationProbability)
		}

		if !strings.Contains(pred.Recommendation, "virtual WAF") {
			t.Errorf("Expected virtual WAF mitigation recommendation, got: %s", pred.Recommendation)
		}
	})
}
