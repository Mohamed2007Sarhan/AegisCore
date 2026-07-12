package wazuh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"sync"
	"time"

	"security-core/internal/collectors"
	"security-core/internal/eventbus"
	"security-core/internal/models"
	"security-core/internal/normalizer"
)

type Collector struct {
	alertsPath   string
	apiURL       string
	apiUsername  string
	apiPassword  string
	eventBus     eventbus.EventBus
	status       string
	token        string
	tokenMutex   sync.RWMutex
	httpClient   *http.Client
	tokenExpiry  time.Time
}

// NewCollector creates a new Wazuh Collector.
func NewCollector(alertsPath string, apiURL string, username string, password string, eb eventbus.EventBus) *Collector {
	return &Collector{
		alertsPath:  alertsPath,
		apiURL:      apiURL,
		apiUsername:  username,
		apiPassword:  password,
		eventBus:    eb,
		status:      "stopped",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *Collector) Start(ctx context.Context) error {
	c.status = "healthy"

	// Start token management background routine
	if c.apiURL != "" {
		if err := c.authenticate(); err != nil {
			c.status = "degraded"
		} else {
			go c.tokenRefreshLoop(ctx)
		}
	}

	// Start tailing Wazuh alerts.json
	tailer := collectors.NewFileTailer(c.alertsPath)
	go tailer.Tail(ctx, c.processLine, 500*time.Millisecond)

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
	return "wazuh"
}

func (c *Collector) authenticate() error {
	c.tokenMutex.Lock()
	defer c.tokenMutex.Unlock()

	url := fmt.Sprintf("%s/security/user/authenticate", c.apiURL)
	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return err
	}

	req.SetBasicAuth(c.apiUsername, c.apiPassword)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authentication failed with status: %d", resp.StatusCode)
	}

	bodyBytes, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	var authResp struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}

	if err := json.Unmarshal(bodyBytes, &authResp); err != nil {
		return err
	}

	c.token = authResp.Data.Token
	// Wazuh tokens typically expire in 900 seconds (15 minutes). We refresh at 10 minutes.
	c.tokenExpiry = time.Now().Add(10 * time.Minute)
	return nil
}

func (c *Collector) tokenRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if time.Now().After(c.tokenExpiry) {
				if err := c.authenticate(); err != nil {
					c.status = "degraded"
				} else {
					c.status = "healthy"
				}
			}
		}
	}
}

// Request executes a parameterized HTTP API call with JWT authentication and rate limiting retry logic.
func (c *Collector) Request(method, path string, body []byte) ([]byte, error) {
	c.tokenMutex.RLock()
	token := c.token
	c.tokenMutex.RUnlock()

	url := fmt.Sprintf("%s%s", c.apiURL, path)
	
	// Implementation of exponential backoff retry for HTTP 429 (Too Many Requests)
	var resp *http.Response
	var err error
	backoff := 1 * time.Second

	for attempt := 0; attempt < 3; attempt++ {
		req, errReq := http.NewRequest(method, url, bytes.NewBuffer(body))
		if errReq != nil {
			return nil, errReq
		}

		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
		req.Header.Set("Content-Type", "application/json")

		resp, err = c.httpClient.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusTooManyRequests {
				resp.Body.Close()
				time.Sleep(backoff)
				backoff *= 2
				continue
			}
			break
		}
		time.Sleep(backoff)
		backoff *= 2
	}

	if err != nil {
		return nil, fmt.Errorf("api request failed after retries: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("api request returned status %d", resp.StatusCode)
	}

	return ioutil.ReadAll(resp.Body)
}

func (c *Collector) processLine(line string) {
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		return
	}

	event, err := c.Normalize(parsed, line)
	if err == nil {
		c.eventBus.Publish(event)
	}
}

// Normalize parses wazuh alerts.json and maps to unified event model.
func (c *Collector) Normalize(parsed map[string]interface{}, raw string) (models.SecurityEvent, error) {
	alertID, _ := parsed["id"].(string)
	if alertID == "" {
		alertID = fmt.Sprintf("wazuh-%d", time.Now().UnixNano())
	}

	timestampStr, _ := parsed["timestamp"].(string)
	timestamp, err := time.Parse(time.RFC3339, timestampStr)
	if err != nil {
		timestamp = time.Now()
	}

	var ruleID, description string
	var ruleLevel int
	severity := "info"
	var tags []string

	if ruleMap, ok := parsed["rule"].(map[string]interface{}); ok {
		ruleID, _ = ruleMap["id"].(string)
		description, _ = ruleMap["description"].(string)
		
		// Parse MITRE ATT&CK information if available
		if mitreMap, ok := ruleMap["mitre"].(map[string]interface{}); ok {
			if idList, exists := mitreMap["id"]; exists {
				switch ids := idList.(type) {
				case []interface{}:
					for _, item := range ids {
						if code, ok := item.(string); ok {
							tags = append(tags, code)
						}
					}
				case string:
					tags = append(tags, ids)
				}
			}
		}

		if lv, ok := ruleMap["level"].(float64); ok {
			ruleLevel = int(lv)
		}

		// Map Wazuh level to unified severity using centralized normalizer
		severity = normalizer.MapWazuhLevel(ruleLevel)
	}

	var agentID, agentName, agentIP string
	if agentMap, ok := parsed["agent"].(map[string]interface{}); ok {
		agentID, _ = agentMap["id"].(string)
		agentName, _ = agentMap["name"].(string)
		agentIP, _ = agentMap["ip"].(string)
	}

	var srcIP, destIP string
	var srcPort, destPort int
	if dataMap, ok := parsed["data"].(map[string]interface{}); ok {
		srcIP, _ = dataMap["srcip"].(string)
		destIP, _ = dataMap["dstip"].(string)

		if sp, ok := dataMap["srcport"].(float64); ok {
			srcPort = int(sp)
		}
		if dp, ok := dataMap["dstport"].(float64); ok {
			destPort = int(dp)
		}
	}

	if srcIP == "" {
		srcIP = agentIP
	}

	// Enrich metadata with rule and agent tags
	metadata := make(map[string]interface{})
	metadata["rule_id"] = ruleID
	metadata["agent_id"] = agentID
	metadata["agent_name"] = agentName
	metadata["rule_level"] = ruleLevel

	// Copy other details
	for k, v := range parsed {
		if k != "rule" && k != "agent" && k != "data" {
			metadata[k] = v
		}
	}

	event := models.SecurityEvent{
		ID:            alertID,
		Source:        "wazuh",
		EventType:     "alert",
		Severity:      severity,
		Timestamp:     timestamp,
		SourceIP:      srcIP,
		DestinationIP: destIP,
		SourcePort:    srcPort,
		DestPort:      destPort,
		Description:   description,
		Metadata:      metadata,
		RawData:       raw,
	}

	return event, nil
}
