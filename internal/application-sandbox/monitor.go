package sandbox

import (
	"fmt"
	"io/ioutil"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type BehaviorMonitor struct {
	mu           sync.Mutex
	reputationDB map[string]bool // Domain -> Malicious (true/false)
}

func NewBehaviorMonitor() *BehaviorMonitor {
	db := map[string]bool{
		"malicious-command.com": true,
		"attacker-c2.org":       true,
		"exfil-data.net":        true,
		"evil-download.com":     true,
	}
	return &BehaviorMonitor{
		reputationDB: db,
	}
}

// WatchWorkspace monitors directory modification files in a separate thread.
func (m *BehaviorMonitor) WatchWorkspace(stopChan <-chan bool, sb *Sandbox) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	seenFiles := make(map[string]bool)
	// Seed with initial exe
	seenFiles[sb.ExePath] = true

	for {
		select {
		case <-stopChan:
			return
		case <-ticker.C:
			files, err := ioutil.ReadDir(sb.Workspace)
			if err != nil {
				continue
			}

			for _, file := range files {
				path := filepath.Join(sb.Workspace, file.Name())
				if !seenFiles[path] {
					seenFiles[path] = true
					sb.AddBehavior(fmt.Sprintf("File Created inside isolated folder: %s", file.Name()))
					
					// Detect suspicious persistence attempt
					if strings.Contains(strings.ToLower(file.Name()), "startup") || 
						strings.Contains(strings.ToLower(file.Name()), "runkey") || 
						filepath.Ext(file.Name()) == ".bat" {
						sb.AddBehavior(fmt.Sprintf("Suspicious persistent installer signature: %s", file.Name()))
					}
				}
			}
		}
	}
}

// AuditNetworkConnection inspects outbound domains against threat intelligence feeds.
func (m *BehaviorMonitor) AuditNetworkConnection(sb *Sandbox, domain string, port int) bool {
	sb.AddNetwork(fmt.Sprintf("Outgoing DNS request query: %s on port %d", domain, port))

	m.mu.Lock()
	isMalicious := m.reputationDB[strings.ToLower(domain)]
	m.mu.Unlock()

	if isMalicious {
		sb.AddNetwork(fmt.Sprintf("Blocked malicious outbound traffic: %s (Domain matches C2 IoC database)", domain))
		sb.AddBehavior("Policy Block active. Process frozen by Behavior Monitor.")
		
		// Auto-freeze sandbox
		_ = sb.Terminate()
		return false
	}

	sb.AddNetwork(fmt.Sprintf("Outbound connection allowed: %s", domain))
	return true
}
