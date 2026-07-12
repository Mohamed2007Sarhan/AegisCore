package tests

import (
	"encoding/json"
	"testing"

	"security-core/internal/collectors/suricata"
	"security-core/internal/collectors/wazuh"
	"security-core/internal/collectors/zeek"
)

func TestSuricataNormalization(t *testing.T) {
	mockLine := `{
		"timestamp": "2026-07-10T22:30:15.123456-0700",
		"flow_id": 987654321,
		"event_type": "alert",
		"src_ip": "192.168.1.50",
		"src_port": 50123,
		"dest_ip": "10.0.0.10",
		"dest_port": 80,
		"proto": "TCP",
		"alert": {
			"action": "allowed",
			"signature_id": 2012345,
			"signature": "ET SCAN Potential SSH Brute Force",
			"category": "Attempted Information Leak",
			"severity": 1
		}
	}`

	col := suricata.NewCollector("", nil)
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(mockLine), &parsed); err != nil {
		t.Fatalf("Failed to parse mock line: %v", err)
	}

	event, err := col.Normalize(parsed, mockLine)
	if err != nil {
		t.Fatalf("Failed to normalize Suricata event: %v", err)
	}

	if event.SourceIP != "192.168.1.50" {
		t.Errorf("Expected SourceIP 192.168.1.50, got %s", event.SourceIP)
	}
	if event.Severity != "critical" { // Suricata severity 1 maps to critical
		t.Errorf("Expected severity critical, got %s", event.Severity)
	}
	if event.Description != "ET SCAN Potential SSH Brute Force" {
		t.Errorf("Unexpected signature: %s", event.Description)
	}
}

func TestZeekTSVNormalization(t *testing.T) {
	tsvParser := zeek.NewTSVParser()
	
	// Inject mock headers
	tsvParser.ParseHeader("#separator \\x09")
	tsvParser.ParseHeader("#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tquery\tqtype_name")
	tsvParser.ParseHeader("#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tstring\tstring")

	mockLine := "1475253015.123456\tCh9\t192.168.1.50\t50123\t8.8.8.8\t53\tudp\tdns\tmalicious-domain.com\tA"
	
	parsed, err := tsvParser.ParseLine(mockLine)
	if err != nil {
		t.Fatalf("Failed to parse Zeek TSV line: %v", err)
	}

	col := zeek.NewCollector("", nil)
	event, err := col.Normalize(parsed, mockLine, "dns")
	if err != nil {
		t.Fatalf("Failed to normalize Zeek TSV event: %v", err)
	}

	if event.SourceIP != "192.168.1.50" {
		t.Errorf("Expected SourceIP 192.168.1.50, got %s", event.SourceIP)
	}
	if event.DestPort != 53 {
		t.Errorf("Expected DestPort 53, got %d", event.DestPort)
	}
	if event.Description != "DNS Query: malicious-domain.com (A)" {
		t.Errorf("Unexpected description: %s", event.Description)
	}
}

func TestWazuhNormalization(t *testing.T) {
	mockLine := `{
		"id": "1475253015.987654",
		"timestamp": "2026-07-10T22:30:15Z",
		"rule": {
			"id": "5710",
			"level": 12,
			"description": "sshd: brute force attack",
			"mitre": {
				"id": ["T1110"]
			}
		},
		"agent": {
			"id": "001",
			"name": "web-server-01",
			"ip": "10.0.0.10"
		},
		"data": {
			"srcip": "192.168.1.50",
			"srcport": 50123
		}
	}`

	col := wazuh.NewCollector("", "", "", "", nil)
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(mockLine), &parsed); err != nil {
		t.Fatalf("Failed to parse mock line: %v", err)
	}

	event, err := col.Normalize(parsed, mockLine)
	if err != nil {
		t.Fatalf("Failed to normalize Wazuh event: %v", err)
	}

	if event.SourceIP != "192.168.1.50" {
		t.Errorf("Expected SourceIP 192.168.1.50, got %s", event.SourceIP)
	}
	if event.Severity != "critical" { // Level 12 maps to critical
		t.Errorf("Expected severity critical, got %s", event.Severity)
	}
}
