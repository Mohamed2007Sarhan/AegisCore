package prediction

import (
	"strings"

	"security-core/internal/logger"
)

type PredictionReport struct {
	AssetID                string  `json:"asset_id"`
	VulnerabilityCVE       string  `json:"vulnerability_cve"`
	ExploitationProbability float64 `json:"exploitation_probability"` // 0.0 - 1.0
	MitigationStatus       string  `json:"mitigation_status"`       // isolated, protected, exposed
	Recommendation         string  `json:"recommendation"`
}

type Engine struct {
	log *logger.Logger
}

func NewEngine(log *logger.Logger) *Engine {
	return &Engine{
		log: log.WithComponent("advanced-risk-predictor"),
	}
}

// PredictExploitation calculates the likelihood that an asset vulnerability will be exploited.
func (e *Engine) PredictExploitation(assetID string, cveID string, exposure string, exploitActive bool) PredictionReport {
	e.log.Info("Running predictive exploitation analysis modeling...", map[string]interface{}{
		"asset_id": assetID,
		"cve_id":   cveID,
	})

	prob := 0.20 // Base probability
	mitigationStatus := "protected"

	if exposure == "public" {
		prob += 0.40
		mitigationStatus = "exposed"
	}
	if exploitActive {
		prob += 0.25
	}
	if strings.HasPrefix(cveID, "CVE-2026") {
		prob += 0.10 // Modern active exploits are highly targeted
	}

	if prob > 1.0 {
		prob = 1.0
	}

	recommendation := "Monitor endpoint metrics."
	if prob >= 0.70 {
		recommendation = "Deploy virtual WAF patches immediately and limit public internet access."
	}

	return PredictionReport{
		AssetID:                assetID,
		VulnerabilityCVE:       cveID,
		ExploitationProbability: prob,
		MitigationStatus:       mitigationStatus,
		Recommendation:         recommendation,
	}
}
