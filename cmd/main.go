package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"security-core/internal/api"
	"security-core/internal/collectors"
	"security-core/internal/collectors/crowdsec"
	"security-core/internal/collectors/suricata"
	"security-core/internal/collectors/wazuh"
	"security-core/internal/collectors/zeek"
	"security-core/internal/config"
	"security-core/internal/eventbus"
	"security-core/internal/logger"
	"security-core/internal/storage"
	"security-core/internal/correlation"
	"security-core/internal/risk"
	"security-core/internal/decision"
	"security-core/internal/policy"
	"security-core/internal/agents"
	"security-core/internal/application-sandbox"
	"security-core/internal/fleet-management"
	"security-core/internal/policy-manager"
	"security-core/internal/incidents"
	"security-core/internal/recovery-protection"
	"security-core/internal/ransomware-response"
	"security-core/internal/file-analysis"
	"security-core/internal/service-monitor"
	"security-core/internal/cve-matcher"
	"security-core/internal/mitigation"
	"security-core/internal/virtual-patching"
	"security-core/internal/agent-orchestrator"
	"security-core/internal/ai-soc"
	"security-core/internal/reasoning"
	"security-core/internal/threat-hunting"
	"security-core/internal/investigation"
	"security-core/internal/security-memory"
	"security-core/internal/knowledge-graph"
	"security-core/internal/prediction"
	"security-core/internal/high-availability"
	"security-core/internal/distributed"
	"security-core/internal/enterprise"
	"security-core/internal/performance"
	"security-core/internal/disaster-recovery"
	"security-core/internal/platform-monitoring"
	"security-core/internal/self-protection"
	"security-core/internal/zero-trust"
	"security-core/internal/ai-security"
	"security-core/internal/security-testing"
	"security-core/internal/attack-simulation"
	"security-core/internal/compliance"
)

func main() {
	configPath := flag.String("config", "configs/config.yaml", "Path to config file")
	flag.Parse()

	// Initialize structured logger for bootstrap
	log := logger.NewLogger("bootstrap")
	log.Info("Initializing Enterprise Security Integration Platform...", nil)

	// 1. Load and validate configuration
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		log.Fatal("Configuration load failed", map[string]interface{}{"error": err.Error()})
	}
	log.Info("Configuration loaded and verified.", nil)

	// 2. Initialize asynchronous EventBus
	bus := eventbus.NewLocalEventBus(5000)
	defer bus.Close()
	log.Info("Asynchronous Event Bus initialized.", nil)

	// 3. Initialize database connection pool with retries
	var store storage.Storage
	for i := 0; i < 5; i++ {
		store, err = storage.NewPostgresStorage(cfg.Database)
		if err == nil {
			break
		}
		log.Warn(fmt.Sprintf("Database connection failed (attempt %d/5), retrying in 3s...", i+1), map[string]interface{}{"error": err.Error()})
		time.Sleep(3 * time.Second)
	}
	if err != nil {
		log.Fatal("Database connection pool failed after retries", map[string]interface{}{"error": err.Error()})
	}
	defer store.Close()
	log.Info("Database connection pool established, schema validated.", nil)

	// 4. Initialize collectors
	suricataCol := suricata.NewCollector(cfg.Collectors.Suricata.EvePath, bus)
	zeekCol := zeek.NewCollector(cfg.Collectors.Zeek.LogDir, bus)
	wazuhCol := wazuh.NewCollector(cfg.Collectors.Wazuh.AlertsPath, "", "", "", bus)
	crowdsecCol := crowdsec.NewCollector(cfg.Collectors.CrowdSec.LAPIURL, cfg.Collectors.CrowdSec.APIKey, cfg.Collectors.CrowdSec.PollIntervalSeconds, bus)

	cols := []collectors.Collector{suricataCol, zeekCol, wazuhCol, crowdsecCol}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 5. Start enabled collectors
	if cfg.Collectors.Suricata.Enabled {
		if err := suricataCol.Start(ctx); err != nil {
			log.Error("Failed to start Suricata collector", map[string]interface{}{"error": err.Error()})
		}
	}
	if cfg.Collectors.Zeek.Enabled {
		if err := zeekCol.Start(ctx); err != nil {
			log.Error("Failed to start Zeek collector", map[string]interface{}{"error": err.Error()})
		}
	}
	if cfg.Collectors.Wazuh.Enabled {
		if err := wazuhCol.Start(ctx); err != nil {
			log.Error("Failed to start Wazuh collector", map[string]interface{}{"error": err.Error()})
		}
	}
	if cfg.Collectors.CrowdSec.Enabled {
		if err := crowdsecCol.Start(ctx); err != nil {
			log.Error("Failed to start CrowdSec collector", map[string]interface{}{"error": err.Error()})
		}
	}

	// 6. Connect Event Bus Subscriber to Database Storage
	storageChan := bus.Subscribe()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-storageChan:
				if !ok {
					return
				}
				if err := store.SaveEvent(event); err != nil {
					log.Error("Failed to save event to database", map[string]interface{}{
						"error":    err.Error(),
						"event_id": event.ID,
					})
				}
			}
		}
	}()

	// 7. Initialize Intelligence Layer Engines
	riskEng := risk.NewRiskEngine()
	decisionEng := decision.NewEngine()
	policyEng := policy.NewPolicyEngine()
	coordinator := agents.NewAgentCoordinator(log, bus)
	sandboxMgr := sandbox.NewManager("")
	sandboxMon := sandbox.NewBehaviorMonitor()
	fleetMgr := fleet.NewFleetManager(log, true)
	policyMgr := policy_manager.NewPolicyManager(log)
	incTracker := incidents.NewTracker(log)
	recManager := recovery_protection.NewRecoveryManager(log)
	ranDetector := ransomware.NewRansomwareDetector(log)
	filePipeline := file_analysis.NewPipeline(log)

	osDetails := service_monitor.DiscoverOSInfo()
	srvMonitor := service_monitor.NewMonitor(log, osDetails)
	cveMatcher := cve_matcher.NewMatcher(log)
	mitEngine := mitigation.NewEngine(log)
	patSystem := virtual_patching.NewPatchingSystem(log)

	orchEngine := agent_orchestrator.NewOrchestrator(log)
	socTeam := ai_soc.NewSOCTeam(log, orchEngine)
	reasonEng := reasoning.NewEngine(log)
	hunter := threat_hunting.NewEngine(log)
	investig := investigation.NewInvestigator(log)
	memory := security_memory.NewMemoryStore(log)
	graph := knowledge_graph.NewGraph(log)
	predict := prediction.NewEngine(log)

	haCtrl := high_availability.NewHAController(log, "node-local-01", "primary")
	distCore := distributed.NewDistributedCore(log)
	clManager := enterprise.NewClusterManager(log)
	perfMgr := performance.NewBackpressureManager(log, 5000)
	drMgr := disaster_recovery.NewDRManager(log)
	platMon := platform_monitoring.NewMonitor(log)

	watchdog := self_protection.NewWatchdog(log)
	_ = watchdog.AddFileWatch(*configPath)

	verifier := zero_trust.NewVerifier(log)
	aiGuard := ai_security.NewGuard(log)
	tester := security_testing.NewTester(log)
	sim := attack_simulation.NewSimulator(log)
	compiler := compliance.NewCompiler(log)

	// Wire Service Discovery -> Matcher -> Mitigation Engine -> Platform Decisions & Active Policy Locking
	srvMonitor.RegisterChangeCallback(func() {
		services := srvMonitor.GetServices()
		matches := cveMatcher.MatchInventory(services)
		for _, m := range matches {
			plan := mitEngine.AssessAndCreatePlan(m.CVEID, m.ServiceName, m.CalculatedRisk, m.ExposureLevel)
			dec := mitEngine.ConvertToDecision(plan)
			decisionEng.AddDecision(dec)

			// Execute automatic locking policy for applied mitigations to close the exploit path
			if plan.Status == "applied" {
				log.Warn(fmt.Sprintf("Vulnerability matched. Executing automatic locking policy for service %s matching %s", m.ServiceName, m.CVEID), nil)
				policyRule := policyMgr.AddRule(plan.Action, m.ServiceName, "system-auto-mitigation")
				policyMgr.DeployPolicy(policyRule.ID, []string{"srv-local-agent"})
				policyMgr.AcknowledgePolicy(policyRule.ID, "srv-local-agent", true)
			}
		}
	})

	// Spawns the Continuous System Monitoring & Discovery Daemon (Continuous polling loops)
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		discovered := false

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				log.Info("Continuous Discovery Daemon: Performing dynamic local port scans and host security checks...", nil)
				srvMonitor.DiscoverLocalServices()
				if !discovered {
					discovered = true
					// Simulate finding a new exposed database server
					srvMonitor.AddService(service_monitor.ServiceInfo{
						Name:          "postgresql",
						Version:       "14.0", // Matches critical CVE-2026-9999
						Port:          5432,
						Configuration: map[string]interface{}{"public_access": true},
						ExposureLevel: "public",
						RunningStatus: "running",
					})
				}
			}
		}
	}()

	// 8. Initialize Correlation Engine
	correlator := correlation.NewCorrelationEngine(log, bus, 5*time.Minute)
	go correlator.Start(ctx)
	log.Info("Correlation Engine started (sliding window: 5m).", nil)

	// 9. Core Dispatcher: Connect Correlator -> Agents -> Decision/Policy Engine
	go func() {
		dispatched := make(map[string]bool)
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				incidents := correlator.GetIncidents()
				for _, inc := range incidents {
					if !dispatched[inc.ID] {
						dispatched[inc.ID] = true
						
						go func(incident correlation.Incident) {
							coordinator.DispatchIncident(ctx, incident.ID, incident.Evidence)
							
							// Map risk level to recommended action
							action := "collect_evidence"
							if incident.RiskScore >= 8 {
								action = "block_ip"
							} else if incident.RiskScore >= 6 {
								action = "create_firewall_rule"
							}
							
							rawDec := decision.Decision{
								ID:        fmt.Sprintf("dec-%d", time.Now().UnixNano()),
								Action:    action,
								Risk:      incident.RiskScore,
								Reason:    fmt.Sprintf("Auto-recommendation following multi-agent review for incident %s", incident.ID),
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

	// 10. Initialize REST and WebSocket API Server
	apiServer := api.NewServer(log, bus, store, cols, correlator, riskEng, decisionEng, coordinator, sandboxMgr, sandboxMon, fleetMgr, policyMgr, incTracker, recManager, ranDetector, filePipeline, srvMonitor, cveMatcher, mitEngine, patSystem, orchEngine, socTeam, reasonEng, hunter, investig, memory, graph, predict, haCtrl, distCore, clManager, perfMgr, drMgr, platMon, watchdog, verifier, aiGuard, tester, sim, compiler, cfg.API.Authentication.JWTSecret)
	mux := http.NewServeMux()
	apiServer.RegisterRoutes(mux)

	// Start WebSocket streaming broadcaster
	go apiServer.StartBroadcasting(ctx)

	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.API.Port),
		Handler: mux,
	}

	go func() {
		log.Info(fmt.Sprintf("API Server listening on http://localhost:%d", cfg.API.Port), nil)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal("API Server runtime error", map[string]interface{}{"error": err.Error()})
		}
	}()

	// 8. Graceful Shutdown Handlers
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	sig := <-sigChan
	log.Info(fmt.Sprintf("Received shutdown signal %s. Initiating graceful shutdown...", sig), nil)

	// Shutdown collectors
	for _, col := range cols {
		if err := col.Stop(); err != nil {
			log.Error(fmt.Sprintf("Error stopping collector %s", col.Name()), map[string]interface{}{"error": err.Error()})
		}
	}

	cancel()

	// Shutdown HTTP Server
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Error("HTTP server shutdown error", map[string]interface{}{"error": err.Error()})
	}

	log.Info("Security Integration Core stopped.", nil)
}
