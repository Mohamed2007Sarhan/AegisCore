package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SecurityEvent represents the unified structure for all security events in the platform.
type SecurityEvent struct {
	ID            string                 `json:"id"`
	Source        string                 `json:"source"`                  // e.g. crowdsec, suricata, zeek, wazuh
	EventType     string                 `json:"event_type"`              // alert, conn, dns, decision, etc.
	Severity      string                 `json:"severity"`                // info, low, medium, high, critical
	Timestamp     time.Time              `json:"timestamp"`
	SourceIP      string                 `json:"source_ip,omitempty"`
	DestinationIP string                 `json:"destination_ip,omitempty"`
	SourcePort    int                    `json:"source_port,omitempty"`
	DestPort      int                    `json:"dest_port,omitempty"`
	Protocol      string                 `json:"protocol,omitempty"`
	Description   string                 `json:"description"`
	Tags          []string               `json:"tags"`                    // Threat classification tags
	Metadata      MetadataMap            `json:"metadata"`                // Extensible metadata
	RawData       string                 `json:"raw_data"`                // Original unparsed event
}

// MetadataMap is a database-compatible map type for JSONB fields.
type MetadataMap map[string]interface{}

// Value satisfies the database/sql/driver.Valuer interface.
func (m MetadataMap) Value() (driver.Value, error) {
	if len(m) == 0 {
		return []byte("{}"), nil
	}
	bytes, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal metadata map: %w", err)
	}
	return bytes, nil
}

// Scan satisfies the database/sql.Scanner interface.
func (m *MetadataMap) Scan(value interface{}) error {
	if value == nil {
		*m = make(MetadataMap)
		return nil
	}
	bytes, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("unexpected type for metadata map scanning: %T", value)
	}
	
	var temp map[string]interface{}
	if err := json.Unmarshal(bytes, &temp); err != nil {
		return fmt.Errorf("failed to unmarshal metadata map: %w", err)
	}
	
	*m = temp
	return nil
}

// Validate validates the event fields against security-core specifications.
func (e *SecurityEvent) Validate() error {
	if strings.TrimSpace(e.ID) == "" {
		return errors.New("event ID is required")
	}
	if strings.TrimSpace(e.Source) == "" {
		return errors.New("event source is required")
	}
	
	sourceLower := strings.ToLower(e.Source)
	if sourceLower != "suricata" && sourceLower != "zeek" && sourceLower != "wazuh" && sourceLower != "crowdsec" {
		return fmt.Errorf("unknown event source: %s", e.Source)
	}

	if e.Timestamp.IsZero() {
		return errors.New("event timestamp is required")
	}

	severityLower := strings.ToLower(e.Severity)
	if severityLower != "info" && severityLower != "low" && severityLower != "medium" && severityLower != "high" && severityLower != "critical" {
		return fmt.Errorf("invalid severity level: %s", e.Severity)
	}

	if strings.TrimSpace(e.Description) == "" {
		return errors.New("event description is required")
	}

	if strings.TrimSpace(e.RawData) == "" {
		return errors.New("raw event data is required for forensic auditing")
	}

	return nil
}
