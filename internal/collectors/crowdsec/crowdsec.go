package crowdsec

import (
	"context"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"time"

	"security-core/internal/eventbus"
	"security-core/internal/models"
)

type Collector struct {
	lapiURL      string
	apiKey       string
	pollInterval time.Duration
	eventBus     eventbus.EventBus
	status       string
	httpClient   *http.Client
}

// NewCollector creates a new CrowdSec Collector.
func NewCollector(lapiURL string, apiKey string, pollIntervalSeconds int, eb eventbus.EventBus) *Collector {
	return &Collector{
		lapiURL:      lapiURL,
		apiKey:       apiKey,
		pollInterval: time.Duration(pollIntervalSeconds) * time.Second,
		eventBus:     eb,
		status:      "stopped",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *Collector) Start(ctx context.Context) error {
	c.status = "healthy"
	go c.pollLoop(ctx)
	return nil
}

func (c *Collector) Stop() error {
	c.status = "stopped"
	return nil
}

func (c *Collector) Health() string {
	return c.status
}

func (c *Collector) Name() string {
	return "crowdsec"
}

func (c *Collector) pollLoop(ctx context.Context) {
	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	// Initial poll with startup=true to get active decisions list
	c.pollDecisions(true)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.pollDecisions(false)
		}
	}
}

type lapiStreamResponse struct {
	New    []lapiDecision `json:"new"`
	Deleted []lapiDecision `json:"deleted"`
}

type lapiDecision struct {
	ID        int64  `json:"id"`
	Origin    string `json:"origin"`
	Scenario  string `json:"scenario"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Type      string `json:"type"`
	Duration  string `json:"duration"`
	Until     string `json:"until"`
}

func (c *Collector) pollDecisions(startup bool) {
	url := fmt.Sprintf("%s/v1/decisions/stream?startup=%t", c.lapiURL, startup)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}

	req.Header.Set("X-Api-Key", c.apiKey)
	req.Header.Set("User-Agent", "security-core-collector/v1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.status = "degraded"
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.status = "degraded"
		return
	}

	bodyBytes, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return
	}

	var streamResp lapiStreamResponse
	if err := json.Unmarshal(bodyBytes, &streamResp); err != nil {
		return
	}

	c.status = "healthy"

	for _, dec := range streamResp.New {
		event := c.Normalize(dec, "new")
		c.eventBus.Publish(event)
	}

	for _, dec := range streamResp.Deleted {
		event := c.Normalize(dec, "deleted")
		c.eventBus.Publish(event)
	}
}

// Normalize converts LAPI decisions into unified SecurityEvents.
func (c *Collector) Normalize(dec lapiDecision, action string) models.SecurityEvent {
	severity := "high"
	if action == "deleted" {
		severity = "info"
	}

	var ipVal string
	if dec.Scope == "Ip" || dec.Scope == "Range" {
		ipVal = dec.Value
	}

	description := fmt.Sprintf("CrowdSec active block decision: %s (%s value: %s) by scenario: %s",
		dec.Type, dec.Scope, dec.Value, dec.Scenario)
	if action == "deleted" {
		description = fmt.Sprintf("CrowdSec block decision expired/removed: %s for %s", dec.Type, dec.Value)
	}

	metadata := map[string]interface{}{
		"decision_id": dec.ID,
		"origin":      dec.Origin,
		"scope":       dec.Scope,
		"value":       dec.Value,
		"duration":    dec.Duration,
		"until":       dec.Until,
		"action":      action,
	}

	rawBytes, _ := json.Marshal(dec)

	var tags []string
	tags = append(tags, "decision", action, dec.Type)

	event := models.SecurityEvent{
		ID:            fmt.Sprintf("crowdsec-%d-%s", dec.ID, action),
		Source:        "crowdsec",
		EventType:     fmt.Sprintf("decision_%s", action),
		Severity:      severity,
		Timestamp:     time.Now(),
		SourceIP:      ipVal,
		Description:   description,
		Metadata:      metadata,
		RawData:       string(rawBytes),
	}

	return event
}
