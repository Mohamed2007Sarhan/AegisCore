package collectors

import "context"

// Collector defines the lifecycle and health contract for all security event collectors.
type Collector interface {
	Start(ctx context.Context) error
	Stop() error
	Health() string // "healthy", "degraded", "unhealthy", "stopped"
	Name() string   // "suricata", "zeek", "wazuh", "crowdsec"
}
