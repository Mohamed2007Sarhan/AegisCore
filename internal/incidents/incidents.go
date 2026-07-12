package incidents

import (
	"fmt"
	"sync"
	"time"

	"security-core/internal/logger"
	"security-core/internal/models"
)

type GlobalIncident struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"type"` // e.g. "Coordinated Campaign", "Isolated Intrusion"
	RiskScore       int                    `json:"risk_score"`
	AffectedServers []string               `json:"affected_servers"`
	Evidence        []models.SecurityEvent `json:"evidence"`
	Timestamp       time.Time              `json:"timestamp"`
}

type Tracker struct {
	mu        sync.RWMutex
	log       *logger.Logger
	incidents []GlobalIncident
}

func NewTracker(log *logger.Logger) *Tracker {
	return &Tracker{
		log:       log.WithComponent("fleet-incidents-tracker"),
		incidents: make([]GlobalIncident, 0),
	}
}

// IngestAlert registers a local event and checks for network-wide patterns.
func (t *Tracker) IngestAlert(serverID string, event models.SecurityEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()

	// Check if this event correlates with any active coordinated campaigns (e.g. matching SourceIP or Description)
	for i, gi := range t.incidents {
		if gi.Type == "Coordinated Attack Campaign" {
			for _, ev := range gi.Evidence {
				if (event.SourceIP != "" && ev.SourceIP == event.SourceIP) || 
					(event.Description != "" && ev.Description == event.Description) {
					
					// Append to coordinated campaign
					t.incidents[i].Evidence = append(t.incidents[i].Evidence, event)
					t.incidents[i].AffectedServers = appendUnique(t.incidents[i].AffectedServers, serverID)
					if t.incidents[i].RiskScore < 10 {
						t.incidents[i].RiskScore++
					}
					t.log.Warn("Coordinated campaign expanded to new server node", map[string]interface{}{
						"campaign_id": gi.ID,
						"server_id":   serverID,
						"risk_score":  t.incidents[i].RiskScore,
					})
					return
				}
			}
		}
	}

	// Also look for past isolated incidents that match this new alert to group them
	for i, gi := range t.incidents {
		if len(gi.AffectedServers) == 1 && gi.AffectedServers[0] != serverID {
			for _, ev := range gi.Evidence {
				if (event.SourceIP != "" && ev.SourceIP == event.SourceIP) || 
					(event.Description != "" && ev.Description == event.Description) {
					
					// Upgrade to coordinated campaign!
					t.incidents[i].Type = "Coordinated Attack Campaign"
					t.incidents[i].Evidence = append(t.incidents[i].Evidence, event)
					t.incidents[i].AffectedServers = append(t.incidents[i].AffectedServers, serverID)
					t.incidents[i].RiskScore = 8 // Elevate base risk for coordinated campaign
					t.log.Warn("Intrusion pattern upgraded to COORDINATED CAMPAIGN across fleet", map[string]interface{}{
						"campaign_id":      gi.ID,
						"affected_servers": t.incidents[i].AffectedServers,
					})
					return
				}
			}
		}
	}

	// Otherwise, register as a new isolated incident
	now := time.Now()
	gi := GlobalIncident{
		ID:              fmt.Sprintf("ginc-%d", now.UnixNano()),
		Type:            "Isolated Intrusion",
		RiskScore:       4,
		AffectedServers: []string{serverID},
		Evidence:        []models.SecurityEvent{event},
		Timestamp:       now,
	}
	t.incidents = append(t.incidents, gi)
}

func (t *Tracker) GetGlobalIncidents() []GlobalIncident {
	t.mu.RLock()
	defer t.mu.RUnlock()

	copied := make([]GlobalIncident, len(t.incidents))
	copy(copied, t.incidents)
	return copied
}

func appendUnique(slice []string, s string) []string {
	for _, x := range slice {
		if x == s {
			return slice
		}
	}
	return append(slice, s)
}
