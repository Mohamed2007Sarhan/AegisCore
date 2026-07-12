package normalizer

import "strings"

// Severity represents unified platforms threat levels.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// NormalizeSeverity maps arbitrary string severities to standardized platform levels.
func NormalizeSeverity(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "1", "critical", "fatal", "emerg", "panic":
		return string(SeverityCritical)
	case "2", "high", "err", "error":
		return string(SeverityHigh)
	case "3", "medium", "warn", "warning":
		return string(SeverityMedium)
	case "4", "low", "notice":
		return string(SeverityLow)
	default:
		return string(SeverityInfo)
	}
}

// MapWazuhLevel converts Wazuh levels (0-15) to unified severity levels.
func MapWazuhLevel(level int) string {
	switch {
	case level >= 12:
		return string(SeverityCritical)
	case level >= 8:
		return string(SeverityHigh)
	case level >= 4:
		return string(SeverityMedium)
	case level >= 1:
		return string(SeverityLow)
	default:
		return string(SeverityInfo)
	}
}
