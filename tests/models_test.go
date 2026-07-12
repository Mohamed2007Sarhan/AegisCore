package tests

import (
	"testing"
	"time"

	"security-core/internal/models"
)

func TestSecurityEventValidation(t *testing.T) {
	tests := []struct {
		name    string
		event   models.SecurityEvent
		wantErr bool
	}{
		{
			name: "Valid Event",
			event: models.SecurityEvent{
				ID:          "evt-123",
				Source:      "suricata",
				EventType:   "alert",
				Severity:    "high",
				Timestamp:   time.Now(),
				Description: "Signature match",
				RawData:     "{}",
			},
			wantErr: false,
		},
		{
			name: "Missing ID",
			event: models.SecurityEvent{
				ID:          "",
				Source:      "suricata",
				EventType:   "alert",
				Severity:    "high",
				Timestamp:   time.Now(),
				Description: "Signature match",
				RawData:     "{}",
			},
			wantErr: true,
		},
		{
			name: "Unknown Source",
			event: models.SecurityEvent{
				ID:          "evt-123",
				Source:      "nmap", // Unknown tool
				EventType:   "scan",
				Severity:    "low",
				Timestamp:   time.Now(),
				Description: "Port scan detected",
				RawData:     "{}",
			},
			wantErr: true,
		},
		{
			name: "Zero Timestamp",
			event: models.SecurityEvent{
				ID:          "evt-123",
				Source:      "zeek",
				EventType:   "conn",
				Severity:    "info",
				Timestamp:   time.Time{}, // Zero timestamp
				Description: "Connection report",
				RawData:     "{}",
			},
			wantErr: true,
		},
		{
			name: "Invalid Severity",
			event: models.SecurityEvent{
				ID:          "evt-123",
				Source:      "wazuh",
				EventType:   "alert",
				Severity:    "extremely-high", // Invalid level
				Timestamp:   time.Now(),
				Description: "HIDS alert",
				RawData:     "{}",
			},
			wantErr: true,
		},
		{
			name: "Missing RawData",
			event: models.SecurityEvent{
				ID:          "evt-123",
				Source:      "crowdsec",
				EventType:   "decision",
				Severity:    "critical",
				Timestamp:   time.Now(),
				Description: "IP Ban",
				RawData:     "", // Empty raw audit logs
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.event.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("SecurityEvent.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
