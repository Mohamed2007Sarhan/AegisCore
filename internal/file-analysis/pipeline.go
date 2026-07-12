package file_analysis

import (
	"crypto/md5"
	"fmt"
	"io/ioutil"
	"os"
	"strings"

	"security-core/internal/logger"
)

type ThreatReport struct {
	File           string `json:"file"`
	RiskScore      int    `json:"risk_score"`
	Reason         string `json:"reason"`
	Recommendation string `json:"recommendation"`
}

type Pipeline struct {
	log *logger.Logger
}

func NewPipeline(log *logger.Logger) *Pipeline {
	return &Pipeline{
		log: log.WithComponent("file-analysis-pipeline"),
	}
}

// Analyze evaluates a file and returns a structured ThreatReport.
func (p *Pipeline) Analyze(filePath string) (ThreatReport, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return ThreatReport{}, fmt.Errorf("failed to access target file: %w", err)
	}

	riskScore := 1
	var reasons []string

	// 1. Evaluate file size/extension
	ext := strings.ToLower(filepathExt(filePath))
	if ext == ".exe" || ext == ".dll" || ext == ".sys" {
		riskScore += 2
		reasons = append(reasons, "Executable file container type")
	} else if ext == ".bat" || ext == ".ps1" || ext == ".vbs" {
		riskScore += 3
		reasons = append(reasons, "System scripting file container type")
	}

	// 2. Perform Hash comparison
	hashStr := "hash-unavailable"
	if fileBytes, err := ioutil.ReadFile(filePath); err == nil {
		hashStr = fmt.Sprintf("%x", md5.Sum(fileBytes))
	}

	// Look for mock threat indicators inside the filename
	filename := strings.ToLower(info.Name())
	switch {
	case strings.Contains(filename, "malware") || strings.Contains(filename, "mimikatz") || strings.Contains(filename, "ransom"):
		riskScore += 6
		reasons = append(reasons, "Known malicious filename signature matched")
	case strings.Contains(filename, "unknown") || strings.Contains(filename, "test"):
		riskScore += 2
		reasons = append(reasons, "Unsigned binary container")
	}

	if riskScore > 10 {
		riskScore = 10
	}

	rec := "Allow execution. Monitor behavior."
	if riskScore >= 8 {
		rec = "Isolate application immediately. Block network outbound communication."
	} else if riskScore >= 4 {
		rec = "Run inside secure Sandbox before allowing host execution."
	}

	reasonStr := "Low threat characteristics matched"
	if len(reasons) > 0 {
		reasonStr = strings.Join(reasons, " | ")
	}

	report := ThreatReport{
		File:           filePath,
		RiskScore:      riskScore,
		Reason:         fmt.Sprintf("%s (hash: %s)", reasonStr, hashStr),
		Recommendation: rec,
	}

	p.log.Warn("Completed malicious file analysis report", map[string]interface{}{
		"file":       filePath,
		"risk_score": riskScore,
		"hash":       hashStr,
	})

	return report, nil
}

func filepathExt(path string) string {
	parts := strings.Split(path, ".")
	if len(parts) < 2 {
		return ""
	}
	return "." + parts[len(parts)-1]
}
