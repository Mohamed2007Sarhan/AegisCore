package performance

import (
	"sync"

	"security-core/internal/logger"
)

type BackpressureManager struct {
	mu           sync.Mutex
	log          *logger.Logger
	queueLimit   int
	currentCount int
	droppedCount int
}

func NewBackpressureManager(log *logger.Logger, limit int) *BackpressureManager {
	return &BackpressureManager{
		log:        log.WithComponent("performance-backpressure-manager"),
		queueLimit: limit,
	}
}

// IngestEvent returns true if event is ingested, false if dropped due to backpressure queue exhaustion.
func (b *BackpressureManager) IngestEvent(severity string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.currentCount >= b.queueLimit {
		// Drop low severity events under heavy backpressure
		if severity == "low" || severity == "medium" {
			b.droppedCount++
			b.log.Warn("Backpressure alert: dropping low severity event due to queue saturation", map[string]interface{}{
				"queue_size": b.currentCount,
				"dropped":    b.droppedCount,
			})
			return false // Dropped
		}
	}

	b.currentCount++
	return true
}

func (b *BackpressureManager) ResolveEvent() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.currentCount > 0 {
		b.currentCount--
	}
}

func (b *BackpressureManager) GetDroppedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.droppedCount
}
