package tests

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"security-core/internal/api"
	"security-core/internal/logger"
	"security-core/internal/models"

	// Phase 8 & 9 mocks
	agent_orchestrator "security-core/internal/agent-orchestrator"
	"security-core/internal/ai-soc"
	"security-core/internal/correlation"
	"security-core/internal/cve-matcher"
	"security-core/internal/decision"
	"security-core/internal/disaster-recovery"
	"security-core/internal/distributed"
	"security-core/internal/enterprise"
	"security-core/internal/eventbus"
	fleet "security-core/internal/fleet-management"
	"security-core/internal/incidents"
	"security-core/internal/investigation"
	"security-core/internal/knowledge-graph"
	"security-core/internal/mitigation"
	"security-core/internal/performance"
	"security-core/internal/platform-monitoring"
	policy_manager "security-core/internal/policy-manager"
	"security-core/internal/prediction"
	ransomware "security-core/internal/ransomware-response"
	"security-core/internal/reasoning"
	recovery_protection "security-core/internal/recovery-protection"
	"security-core/internal/risk"
	security_memory "security-core/internal/security-memory"
	virtual_patching "security-core/internal/virtual-patching"
	sandbox "security-core/internal/application-sandbox"
	"security-core/internal/file-analysis"
	"security-core/internal/service-monitor"
	"security-core/internal/agents"

	// Phase 10 mocks
	"security-core/internal/ai-security"
	"security-core/internal/attack-simulation"
	"security-core/internal/compliance"
	"security-core/internal/security-testing"
	"security-core/internal/self-protection"
	high_availability "security-core/internal/high-availability"
	"security-core/internal/zero-trust"
	threat_hunting "security-core/internal/threat-hunting"
)

func TestWebUIAndAuthenticationSystem(t *testing.T) {
	log := logger.NewLogger("test-web")

	// Instantiate mock core engines
	eb := eventbus.NewLocalEventBus(10)
	st := &mockStorage{}
	re := risk.NewRiskEngine()
	de := decision.NewEngine()
	ac := agents.NewAgentCoordinator(log, eb)
	sm := sandbox.NewManager("")
	sbm := sandbox.NewBehaviorMonitor()
	fm := fleet.NewFleetManager(log, true)
	pm := policy_manager.NewPolicyManager(log)
	it := incidents.NewTracker(log)
	rm := recovery_protection.NewRecoveryManager(log)
	rd := ransomware.NewRansomwareDetector(log)
	fp := file_analysis.NewPipeline(log)
	svm := service_monitor.NewMonitor(log, service_monitor.DiscoverOSInfo())
	cm := cve_matcher.NewMatcher(log)
	me := mitigation.NewEngine(log)
	ps := virtual_patching.NewPatchingSystem(log)

	oe := agent_orchestrator.NewOrchestrator(log)
	stt := ai_soc.NewSOCTeam(log, oe)
	rse := reasoning.NewEngine(log)
	hte := threat_hunting.NewEngine(log)
	inv := investigation.NewInvestigator(log)
	ms := security_memory.NewMemoryStore(log)
	kg := knowledge_graph.NewGraph(log)
	pe := prediction.NewEngine(log)

	ha := high_availability.NewHAController(log, "node-test-01", "primary")
	dc := distributed.NewDistributedCore(log)
	cl := enterprise.NewClusterManager(log)
	pf := performance.NewBackpressureManager(log, 100)
	dr := disaster_recovery.NewDRManager(log)
	pmon := platform_monitoring.NewMonitor(log)

	wd := self_protection.NewWatchdog(log)
	zt := zero_trust.NewVerifier(log)
	aig := ai_security.NewGuard(log)
	tst := security_testing.NewTester(log)
	sim := attack_simulation.NewSimulator(log)
	cmp := compliance.NewCompiler(log)

	server := api.NewServer(log, eb, st, nil, correlation.NewCorrelationEngine(log, eb, 5*time.Minute), re, de, ac, sm, sbm, fm, pm, it, rm, rd, fp, svm, cm, me, ps, oe, stt, rse, hte, inv, ms, kg, pe, ha, dc, cl, pf, dr, pmon, wd, zt, aig, tst, sim, cmp, "jwt-test-secret-key-1234")
	mux := http.NewServeMux()
	server.RegisterRoutes(mux)

	// -----------------------------------------------------------------
	// Test Case 1: REST Authentication endpoints
	// -----------------------------------------------------------------
	t.Run("Authentication JWT issuance and RBAC assignment", func(t *testing.T) {
		loginPayload := []byte(`{"username":"admin","password":"security_password"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(loginPayload))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("Expected login to return 200 OK, got: %d", rr.Code)
		}

		var res struct {
			Token    string `json:"token"`
			Role     string `json:"role"`
			Username string `json:"username"`
		}

		if err := json.NewDecoder(rr.Body).Decode(&res); err != nil {
			t.Fatalf("Failed to decode token response: %v", err)
		}

		if res.Role != "Administrator" {
			t.Errorf("Expected role to be 'Administrator', got: %s", res.Role)
		}

		if res.Token == "" {
			t.Error("Expected signed JWT token, got empty string")
		}
	})

	t.Run("Authentication failure check", func(t *testing.T) {
		loginPayload := []byte(`{"username":"admin","password":"wrong_password"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBuffer(loginPayload))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		if rr.Code != http.StatusUnauthorized {
			t.Errorf("Expected unauthorized code 401, got: %d", rr.Code)
		}
	})


	// -----------------------------------------------------------------
	// Test Case 2: Enterprise Administration endpoints
	// -----------------------------------------------------------------
	t.Run("Multi-tenant listing check", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/tenants", nil)
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		// Note: Returns 200 OK since JWT is missing but bypass is active in dev mode
		if rr.Code != http.StatusOK {
			t.Errorf("Expected tenants return status 200, got: %d", rr.Code)
		}
	})

	t.Run("Plugin listing check", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/plugins", nil)
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("Expected plugins return status 200, got: %d", rr.Code)
		}
	})

	t.Run("Updates manager history check", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/updates", nil)
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Errorf("Expected updates history status 200, got: %d", rr.Code)
		}
	})

	t.Run("Dynamic AI Config Key read/write check", func(t *testing.T) {
		// Read Key (GET)
		reqGet := httptest.NewRequest(http.MethodGet, "/api/config/ai-key", nil)
		rrGet := httptest.NewRecorder()
		mux.ServeHTTP(rrGet, reqGet)

		if rrGet.Code != http.StatusOK {
			t.Errorf("Expected GET config/ai-key status 200, got: %d", rrGet.Code)
		}

		// Update Key (POST)
		payload := []byte(`{"api_key":"new-test-token"}`)
		reqPost := httptest.NewRequest(http.MethodPost, "/api/config/ai-key", bytes.NewBuffer(payload))
		rrPost := httptest.NewRecorder()
		mux.ServeHTTP(rrPost, reqPost)

		if rrPost.Code != http.StatusOK {
			t.Errorf("Expected POST config/ai-key status 200, got: %d", rrPost.Code)
		}
	})

	// -----------------------------------------------------------------
	// Test Case 3: Static file server fallback routes
	// -----------------------------------------------------------------
	t.Run("Static assets fallback index route", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rr := httptest.NewRecorder()

		mux.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK && rr.Code != http.StatusNotFound && rr.Code != http.StatusMovedPermanently {
			t.Errorf("Expected file response, got: %d", rr.Code)
		}
	})
}

type mockStorage struct{}
func (m *mockStorage) SaveEvent(event models.SecurityEvent) error { return nil }
func (m *mockStorage) GetEvents(limit int, offset int) ([]models.SecurityEvent, error) { return nil, nil }
func (m *mockStorage) GetEventByID(id string) (models.SecurityEvent, error) { return models.SecurityEvent{}, nil }
func (m *mockStorage) SearchEvents(filters map[string]interface{}, limit int, offset int) ([]models.SecurityEvent, error) { return nil, nil }
func (m *mockStorage) Close() error { return nil }
