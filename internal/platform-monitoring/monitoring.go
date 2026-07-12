package platform_monitoring

import (
	"sync"

	"security-core/internal/logger"
)

type PlatformMetrics struct {
	CPU          float64 `json:"cpu_usage"`
	MemoryMB     float64 `json:"memory_mb"`
	QueueStatus  string  `json:"queue_status"` // healthy, backlog, critical
	ActiveAgents int     `json:"active_agents"`
	HealthScore  int     `json:"health_score"` // 0-100 scale
}

type Monitor struct {
	mu  sync.Mutex
	log *logger.Logger
}

func NewMonitor(log *logger.Logger) *Monitor {
	return &Monitor{
		log: log.WithComponent("platform-health-monitor"),
	}
}

// ComputeHealthScore evaluates metric thresholds to construct the platform health index.
func (m *Monitor) ComputeHealthScore(cpu float64, mem float64, activeAgents int, queueBacklog int) PlatformMetrics {
	m.mu.Lock()
	defer m.mu.Unlock()

	score := 100

	// Deduct score based on resource saturation
	if cpu > 85.0 {
		score -= 15
	}
	if mem > 8192.0 { // > 8GB
		score -= 10
	}

	queueStatus := "healthy"
	if queueBacklog > 500 {
		score -= 25
		queueStatus = "critical"
	} else if queueBacklog > 100 {
		score -= 10
		queueStatus = "backlog"
	}

	if activeAgents == 0 {
		score -= 5 // Idle node alert
	}

	if score < 0 {
		score = 0
	}

	return PlatformMetrics{
		CPU:          cpu,
		MemoryMB:     mem,
		QueueStatus:  queueStatus,
		ActiveAgents: activeAgents,
		HealthScore:  score,
	}
}
