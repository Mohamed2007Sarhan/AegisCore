package security_memory

import (
	"sync"
	"time"

	"security-core/internal/logger"
)

type MemoryItem struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"` // incident, decision, malware_report
	Summary   string    `json:"summary"`
	Timestamp time.Time `json:"timestamp"`
}

type MemoryStore struct {
	mu    sync.RWMutex
	log   *logger.Logger
	items []MemoryItem
}

func NewMemoryStore(log *logger.Logger) *MemoryStore {
	return &MemoryStore{
		log: log.WithComponent("security-memory-store"),
	}
}

// SaveMemory registers a security intelligence record for future RAG / cognitive lookup.
func (m *MemoryStore) SaveMemory(itemType string, summary string) MemoryItem {
	m.mu.Lock()
	defer m.mu.Unlock()

	item := MemoryItem{
		ID:        time.Now().Format("mem-20060102150405-000"),
		Type:      itemType,
		Summary:   summary,
		Timestamp: time.Now(),
	}
	m.items = append(m.items, item)
	m.log.Info("Stored security intelligence item to cognitive memory bank", map[string]interface{}{
		"mem_id": item.ID,
		"type":   itemType,
	})
	return item
}

func (m *MemoryStore) GetMemories() []MemoryItem {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.items
}
