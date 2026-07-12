package suricata

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"security-core/internal/collectors"
	"security-core/internal/eventbus"
	"security-core/internal/models"
	"security-core/internal/normalizer"
)

type Collector struct {
	evePath  string
	eventBus eventbus.EventBus
	status   string
}

// NewCollector creates a new Suricata Collector.
func NewCollector(evePath string, eb eventbus.EventBus) *Collector {
	return &Collector{
		evePath:  evePath,
		eventBus: eb,
		status:   "stopped",
	}
}

func (c *Collector) Start(ctx context.Context) error {
	tailer := collectors.NewFileTailer(c.evePath)
	c.status = "healthy"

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
	return "suricata"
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

// Normalize converts a raw Suricata JSON record into the unified SecurityEvent format.
func (c *Collector) Normalize(parsed map[string]interface{}, raw string) (models.SecurityEvent, error) {
	eventType, _ := parsed["event_type"].(string)
	if eventType == "" {
		eventType = "unknown"
	}

	timestampStr, _ := parsed["timestamp"].(string)
	timestamp, err := time.Parse("2006-01-02T15:04:05.999999-0700", timestampStr)
	if err != nil {
		timestamp, err = time.Parse(time.RFC3339, timestampStr)
		if err != nil {
			timestamp = time.Now()
		}
	}

	srcIP, _ := parsed["src_ip"].(string)
	destIP, _ := parsed["dest_ip"].(string)

	var srcPort int
	if sp, ok := parsed["src_port"].(float64); ok {
		srcPort = int(sp)
	}
	var destPort int
	if dp, ok := parsed["dest_port"].(float64); ok {
		destPort = int(dp)
	}

	proto, _ := parsed["proto"].(string)

	severity := "info"
	description := fmt.Sprintf("Suricata network event: %s", eventType)
	var tags []string

	if eventType == "alert" {
		tags = append(tags, "alert")
		if alertMap, ok := parsed["alert"].(map[string]interface{}); ok {
			sig, _ := alertMap["signature"].(string)
			if sig != "" {
				description = sig
			}
			category, _ := alertMap["category"].(string)
			if category != "" {
				tags = append(tags, category)
			}

			// Map Suricata severity using centralized normalizer
			if sevVal, exists := alertMap["severity"]; exists {
				var sevNum int
				switch v := sevVal.(type) {
				case float64:
					sevNum = int(v)
				case string:
					sevNum, _ = strconv.Atoi(v)
				}
				severity = normalizer.NormalizeSeverity(strconv.Itoa(sevNum))
			}
		}
	} else {
		// Network connection, DNS, HTTP, or TLS logs
		tags = append(tags, eventType)
		switch eventType {
		case "dns":
			if dnsMap, ok := parsed["dns"].(map[string]interface{}); ok {
				query, _ := dnsMap["rrname"].(string)
				qtype, _ := dnsMap["rrtype"].(string)
				description = fmt.Sprintf("DNS Query: %s (%s)", query, qtype)
			}
		case "http":
			if httpMap, ok := parsed["http"].(map[string]interface{}); ok {
				method, _ := httpMap["http_method"].(string)
				host, _ := httpMap["hostname"].(string)
				uri, _ := httpMap["url"].(string)
				description = fmt.Sprintf("HTTP Request: %s %s%s", method, host, uri)
			}
		case "tls":
			if tlsMap, ok := parsed["tls"].(map[string]interface{}); ok {
				subject, _ := tlsMap["subject"].(string)
				sni, _ := tlsMap["sni"].(string)
				if sni != "" {
					description = fmt.Sprintf("TLS SNI: %s", sni)
				} else {
					description = fmt.Sprintf("TLS Subject: %s", subject)
				}
			}
		}
	}

	var flowID string
	if fid, ok := parsed["flow_id"].(float64); ok {
		flowID = fmt.Sprintf("suricata-%d", int64(fid))
	} else {
		flowID = fmt.Sprintf("suricata-%d", timestamp.UnixNano())
	}

	event := models.SecurityEvent{
		ID:            flowID,
		Source:        "suricata",
		EventType:     eventType,
		Severity:      severity,
		Timestamp:     timestamp,
		SourceIP:      srcIP,
		DestinationIP: destIP,
		SourcePort:    srcPort,
		DestPort:      destPort,
		Protocol:      proto,
		Description:   description,
		Metadata:      parsed,
		RawData:       raw,
	}

	return event, nil
}
