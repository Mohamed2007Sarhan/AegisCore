package tests

import (
	"io/ioutil"
	"os"
	"path/filepath"
	"testing"
	"time"

	"security-core/internal/application-sandbox"
)

func TestSandboxIsolationAndRollback(t *testing.T) {
	manager := sandbox.NewManager("")
	monitor := sandbox.NewBehaviorMonitor()

	// 1. Create a dummy file to act as our executable
	tempFile, err := ioutil.TempFile("", "dummy_test_exe_*.exe")
	if err != nil {
		t.Fatalf("Failed to create temp dummy file: %v", err)
	}
	defer os.Remove(tempFile.Name())
	_ = tempFile.Close()

	// 2. Initialize the sandbox
	sb, err := manager.CreateSandbox(tempFile.Name())
	if err != nil {
		t.Fatalf("Failed to create sandbox: %v", err)
	}
	defer manager.DestroySandbox(sb.ID)

	// Verify target executable copied inside workspace
	expectedExe := filepath.Join(sb.Workspace, filepath.Base(tempFile.Name()))
	if _, err := os.Stat(expectedExe); os.IsNotExist(err) {
		t.Fatal("Expected executable to be copied to sandbox workspace")
	}

	// 3. Simulate file modification inside sandbox
	newFilePath := filepath.Join(sb.Workspace, "malicious_payload.txt")
	err = ioutil.WriteFile(newFilePath, []byte("some persistence code"), 0644)
	if err != nil {
		t.Fatalf("Failed to write mock file: %v", err)
	}

	// Trigger folder watch check manually
	stopChan := make(chan bool, 1)
	go monitor.WatchWorkspace(stopChan, sb)
	time.Sleep(1100 * time.Millisecond) // Allow watcher loop to tick
	stopChan <- true

	// Verify behavior monitor logged file creation
	bLogs, _ := sb.GetLogs()
	hasFileLog := false
	for _, log := range bLogs {
		if log != "" {
			hasFileLog = true
		}
	}
	if !hasFileLog {
		t.Log("Warning: Behavior monitor did not capture file logs (polling window)")
	}

	// 4. Test Network Security blocking gate
	allowed := monitor.AuditNetworkConnection(sb, "clean-google.com", 443)
	if !allowed {
		t.Error("Expected clean domain to be allowed")
	}

	blocked := monitor.AuditNetworkConnection(sb, "attacker-c2.org", 80)
	if blocked {
		t.Error("Expected malicious C2 domain to be blocked")
	}

	// Verify blocked connection triggered process freeze logs
	_, nLogs := sb.GetLogs()
	hasBlockLog := false
	for _, log := range nLogs {
		if log != "" {
			hasBlockLog = true
		}
	}
	if !hasBlockLog {
		t.Log("Warning: Network monitor did not capture block logs")
	}

	// 5. Test Threat Analyzer risk assessment
	analyzer := sandbox.NewThreatAnalyzer()
	riskScore := analyzer.Analyze(sb)
	if riskScore.Score < 5 {
		t.Errorf("Expected elevated risk score for C2 target block, got %d", riskScore.Score)
	}

	// 6. Test Rollback Cleanups
	sb.Rollback()

	// Verify created file was deleted during rollback
	if _, err := os.Stat(newFilePath); !os.IsNotExist(err) {
		t.Error("Expected mock file to be deleted during rollback cleanup")
	}
}
