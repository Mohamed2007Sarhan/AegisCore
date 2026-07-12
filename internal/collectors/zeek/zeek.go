package zeek

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"security-core/internal/collectors"
	"security-core/internal/eventbus"
	"security-core/internal/models"
)

type Collector struct {
	logDir   string
	eventBus eventbus.EventBus
	status   string
}

// NewCollector creates a new Zeek Collector.
func NewCollector(logDir string, eb eventbus.EventBus) *Collector {
	return &Collector{
		logDir:   logDir,
		eventBus: eb,
		status:   "stopped",
	}
}

func (c *Collector) Start(ctx context.Context) error {
	logsToTail := []string{"conn.log", "dns.log", "http.log", "ssl.log"}
	c.status = "healthy"

	for _, logFile := range logsToTail {
		fullPath := filepath.Join(c.logDir, logFile)
		logType := strings.TrimSuffix(logFile, ".log")

		go c.tailLogFile(ctx, fullPath, logType)
	}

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
	return "zeek"
}

func (c *Collector) tailLogFile(ctx context.Context, path string, logType string) {
	tailer := collectors.NewFileTailer(path)
	parser := NewTSVParser()

	tailer.Tail(ctx, func(line string) {
		line = strings.TrimSpace(line)
		if len(line) == 0 {
			return
		}

		// Handle TSV headers
		if strings.HasPrefix(line, "#") {
			parser.ParseHeader(line)
			return
		}

		var parsed map[string]interface{}
		var err error

		// Auto-detect JSON vs TSV
		if strings.HasPrefix(line, "{") {
			err = json.Unmarshal([]byte(line), &parsed)
		} else {
			parsed, err = parser.ParseLine(line)
		}

		if err != nil {
			return
		}

		event, err := c.Normalize(parsed, line, logType)
		if err == nil {
			c.eventBus.Publish(event)
		}
	}, 500*time.Millisecond)
}

// Normalize converts a parsed Zeek record (JSON/TSV) into a unified SecurityEvent.
func (c *Collector) Normalize(parsed map[string]interface{}, raw string, logType string) (models.SecurityEvent, error) {
	var timestamp time.Time
	if tsVal, ok := parsed["ts"]; ok {
		switch v := tsVal.(type) {
		case float64:
			timestamp = time.Unix(0, int64(v*1e9))
		case string:
			// Zeek TSV floats or string timestamp parsing
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				timestamp = time.Unix(0, int64(f*1e9))
			} else {
				t, err := time.Parse(time.RFC3339, v)
				if err == nil {
					timestamp = t
				} else {
					timestamp = time.Now()
				}
			}
		default:
			timestamp = time.Now()
		}
	} else {
		timestamp = time.Now()
	}

	var srcIP, destIP, proto string
	var srcPort, destPort int

	// Extract nested connection ID fields
	if idMap, ok := parsed["id"].(map[string]interface{}); ok {
		srcIP, _ = idMap["orig_h"].(string)
		destIP, _ = idMap["resp_h"].(string)
		if sp, ok := idMap["orig_p"].(float64); ok {
			srcPort = int(sp)
		}
		if dp, ok := idMap["resp_p"].(float64); ok {
			destPort = int(dp)
		}
	} else {
		// Fallback for TSV flat key structures
		srcIP, _ = parsed["id.orig_h"].(string)
		destIP, _ = parsed["id.resp_h"].(string)
		
		// Parse ports if they are stored as strings in TSV
		if spVal, exists := parsed["id.orig_p"]; exists {
			switch p := spVal.(type) {
			case float64:
				srcPort = int(p)
			case string:
				srcPort, _ = strconv.Atoi(p)
			}
		}
		if dpVal, exists := parsed["id.resp_p"]; exists {
			switch p := dpVal.(type) {
			case float64:
				destPort = int(p)
			case string:
				destPort, _ = strconv.Atoi(p)
			}
		}
	}

	proto, _ = parsed["proto"].(string)
	uid, _ := parsed["uid"].(string)
	if uid == "" {
		uid = fmt.Sprintf("zeek-%d", timestamp.UnixNano())
	}

	severity := "info"
	description := fmt.Sprintf("Zeek network transaction: %s", logType)
	var tags []string
	tags = append(tags, logType)

	switch logType {
	case "dns":
		query, _ := parsed["query"].(string)
		qtype, _ := parsed["qtype_name"].(string)
		if query != "" {
			description = fmt.Sprintf("DNS Query: %s (%s)", query, qtype)
			tags = append(tags, "dns-query")
		}
	case "http":
		method, _ := parsed["method"].(string)
		host, _ := parsed["host"].(string)
		uri, _ := parsed["uri"].(string)
		if method != "" {
			description = fmt.Sprintf("HTTP Request: %s %s%s", method, host, uri)
			tags = append(tags, "http-request")
		}
	case "ssl":
		version, _ := parsed["version"].(string)
		cipher, _ := parsed["cipher"].(string)
		serverName, _ := parsed["server_name"].(string)
		if serverName != "" {
			description = fmt.Sprintf("TLS Handshake: %s (SNI: %s) using %s", version, serverName, cipher)
			tags = append(tags, "tls-handshake")
		} else {
			description = fmt.Sprintf("TLS Handshake: %s using %s", version, cipher)
		}
	case "conn":
		service, _ := parsed["service"].(string)
		state, _ := parsed["conn_state"].(string)
		if service != "" {
			description = fmt.Sprintf("Network connection: %s (State: %s)", service, state)
			tags = append(tags, service)
		} else {
			description = fmt.Sprintf("Network connection (State: %s)", state)
		}
	}

	event := models.SecurityEvent{
		ID:            uid,
		Source:        "zeek",
		EventType:     logType,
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
