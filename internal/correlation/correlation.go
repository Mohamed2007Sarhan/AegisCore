package correlation

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"security-core/internal/eventbus"
	"security-core/internal/logger"
	"security-core/internal/models"
	"security-core/internal/risk"
)

// Incident represents a correlated group of security events indicating an active threat scenario.
type Incident struct {
	ID           string                 `json:"id"`
	Type         string                 `json:"type"`
	RiskScore    int                    `json:"risk_score"`
	Timeline     []string               `json:"timeline"`
	Evidence     []models.SecurityEvent `json:"evidence"`
	Timestamp    time.Time              `json:"timestamp"`
	SourceIP     string                 `json:"source_ip"`
	AffectedHost string                 `json:"affected_host"`
	User         string                 `json:"user"`
}

type CorrelationEngine struct {
	mu         sync.RWMutex
	log        *logger.Logger
	eventBus   eventbus.EventBus
	riskEngine *risk.RiskEngine
	window     time.Duration
	history    []models.SecurityEvent
	incidents  []Incident
	incidentMu sync.RWMutex
}

// NewCorrelationEngine creates a new CorrelationEngine with sliding window.
func NewCorrelationEngine(log *logger.Logger, eb eventbus.EventBus, window time.Duration) *CorrelationEngine {
	return &CorrelationEngine{
		log:        log.WithComponent("correlation-engine"),
		eventBus:   eb,
		riskEngine: risk.NewRiskEngine(),
		window:     window,
		history:    make([]models.SecurityEvent, 0),
		incidents:  make([]Incident, 0),
	}
}

func (e *CorrelationEngine) Start(ctx context.Context) {
	ch := e.eventBus.Subscribe()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				e.pruneHistory()
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-ch:
			if !ok {
				return
			}
			e.addEvent(event)
			e.correlateAll()
		}
	}
}

func (e *CorrelationEngine) addEvent(event models.SecurityEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.history = append(e.history, event)
}

func (e *CorrelationEngine) pruneHistory() {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := time.Now()
	var valid []models.SecurityEvent
	for _, evt := range e.history {
		if now.Sub(evt.Timestamp) <= e.window {
			valid = append(valid, evt)
		}
	}
	e.history = valid
}

func (e *CorrelationEngine) correlateAll() {
	e.mu.RLock()
	events := make([]models.SecurityEvent, len(e.history))
	copy(events, e.history)
	e.mu.RUnlock()

	if len(events) < 2 {
		return
	}

	// Grouping indexes for correlation
	byIP := make(map[string][]models.SecurityEvent)
	byHost := make(map[string][]models.SecurityEvent)
	byUser := make(map[string][]models.SecurityEvent)

	for _, evt := range events {
		if evt.SourceIP != "" {
			byIP[evt.SourceIP] = append(byIP[evt.SourceIP], evt)
		}

		// Extract host information from metadata (Wazuh agent_name, or destination IP)
		host := evt.DestinationIP
		if agentName, ok := evt.Metadata["agent_name"].(string); ok && agentName != "" {
			host = agentName
		}
		if host != "" {
			byHost[host] = append(byHost[host], evt)
		}

		// Extract user from metadata (e.g. Wazuh ssh login user)
		if user, ok := evt.Metadata["dstuser"].(string); ok && user != "" {
			byUser[user] = append(byUser[user], evt)
		} else if user, ok := evt.Metadata["srcuser"].(string); ok && user != "" {
			byUser[user] = append(byUser[user], evt)
		}
	}

	// Process IP-based Correlation
	for ip, evts := range byIP {
		if len(evts) >= 2 {
			e.evaluateAndTrigger(evts, "IP-based Correlation", ip, "", "")
		}
	}

	// Process Host-based Correlation
	for host, evts := range byHost {
		if len(evts) >= 3 {
			e.evaluateAndTrigger(evts, "Host-based Correlation", "", host, "")
		}
	}

	// Process User-based Correlation
	for user, evts := range byUser {
		if len(evts) >= 3 {
			e.evaluateAndTrigger(evts, "User-based Correlation", "", "", user)
		}
	}
}

func (e *CorrelationEngine) evaluateAndTrigger(evts []models.SecurityEvent, correlationType string, ip, host, user string) {
	// Call RiskEngine to compute RiskScore
	assetType := "workstation"
	if host != "" {
		if strings.Contains(strings.ToLower(host), "db") {
			assetType = "db-server"
		} else if strings.Contains(strings.ToLower(host), "dc") || strings.Contains(strings.ToLower(host), "admin") {
			assetType = "domain-control"
		} else if strings.Contains(strings.ToLower(host), "web") {
			assetType = "web-server"
		}
	}

	riskScore := e.riskEngine.Calculate(evts, assetType)

	// Trigger incident if RiskScore >= 4
	if riskScore.Score >= 4 {
		e.incidentMu.Lock()
		defer e.incidentMu.Unlock()

		now := time.Now()
		// Deduplicate: prevent generating duplicate active incidents for same source/target within 2 minutes
		for _, inc := range e.incidents {
			if (ip != "" && inc.SourceIP == ip) || (host != "" && inc.AffectedHost == host) || (user != "" && inc.User == user) {
				if now.Sub(inc.Timestamp) < 2*time.Minute {
					return
				}
			}
		}

		timeline := []string{}
		for _, evt := range evts {
			timeline = append(timeline, fmt.Sprintf("[%s] %s: %s", evt.Timestamp.Format("15:04:05"), evt.Source, evt.Description))
		}

		incidentType := "Possible intrusion attempt"
		if strings.Contains(strings.ToLower(riskScore.Reason), "privilege escalation") {
			incidentType = "Privilege escalation attempt"
		} else if strings.Contains(strings.ToLower(riskScore.Reason), "exploit") {
			incidentType = "Exploitation attempt"
		} else if strings.Contains(strings.ToLower(riskScore.Reason), "reputation") && len(evts) >= 3 {
			incidentType = "Malicious Host Activity"
		}

		incident := Incident{
			ID:           fmt.Sprintf("inc-%d", now.UnixNano()),
			Type:         incidentType,
			RiskScore:    riskScore.Score,
			Timeline:     timeline,
			Evidence:     evts,
			Timestamp:    now,
			SourceIP:      ip,
			AffectedHost: host,
			User:         user,
		}

		e.incidents = append(e.incidents, incident)
		e.log.Warn("Correlated Security Incident Generated", map[string]interface{}{
			"incident_id": incident.ID,
			"type":        incident.Type,
			"risk_score":  incident.RiskScore,
			"source_ip":   ip,
			"host":        host,
			"user":        user,
		})
	}
}

// GetIncidents returns a list of active correlated incidents.
func (e *CorrelationEngine) GetIncidents() []Incident {
	e.incidentMu.RLock()
	defer e.incidentMu.RUnlock()

	copied := make([]Incident, len(e.incidents))
	copy(copied, e.incidents)
	return copied
}
