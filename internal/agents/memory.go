package agents

import (
	"context"
)

// MemoryStore defines the contracts for AI Long-term and Short-term context preservation.
type MemoryStore interface {
	SaveIncidentContext(ctx context.Context, incidentID string, data map[string]interface{}) error
	GetIncidentContext(ctx context.Context, incidentID string) (map[string]interface{}, error)
}

// VectorDB defines the abstraction for Semantic Vector similarity searches.
type VectorDB interface {
	AddEmbedding(ctx context.Context, id string, text string, vector []float32, metadata map[string]interface{}) error
	SearchSimilar(ctx context.Context, queryVector []float32, limit int) ([]SearchResult, error)
}

// SearchResult represents a single record returned from vector search.
type SearchResult struct {
	ID        string                 `json:"id"`
	Distance  float32                `json:"distance"`
	Metadata  map[string]interface{} `json:"metadata"`
	Text      string                 `json:"text"`
}

// RAGEngine represents the retrieval-augmented generation contract.
type RAGEngine interface {
	RetrieveContext(ctx context.Context, query string, limit int) (string, error)
	GenerateExplanation(ctx context.Context, incidentID string, rawLogs []string) (string, error)
}

// MemoryManager implements a local in-memory context store.
type MemoryManager struct {
	ctxHistory map[string]map[string]interface{}
	threatDB   map[string]string // CVE -> description
}

func NewMemoryManager() *MemoryManager {
	return &MemoryManager{
		ctxHistory: make(map[string]map[string]interface{}),
		threatDB:   make(map[string]string),
	}
}

func (m *MemoryManager) SaveIncidentContext(ctx context.Context, incidentID string, data map[string]interface{}) error {
	m.ctxHistory[incidentID] = data
	return nil
}

func (m *MemoryManager) GetIncidentContext(ctx context.Context, incidentID string) (map[string]interface{}, error) {
	if data, exists := m.ctxHistory[incidentID]; exists {
		return data, nil
	}
	return nil, nil
}

// SeedThreatKnowledge mocks threat pattern loading.
func (m *MemoryManager) SeedThreatKnowledge(cve string, description string) {
	m.threatDB[cve] = description
}
