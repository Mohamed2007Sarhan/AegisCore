package storage

import (
	"security-core/internal/models"
)

type MockStorage struct {
	events []models.SecurityEvent
}

func NewMockStorage() *MockStorage {
	return &MockStorage{
		events: make([]models.SecurityEvent, 0),
	}
}

func (m *MockStorage) SaveEvent(event models.SecurityEvent) error {
	m.events = append(m.events, event)
	return nil
}

func (m *MockStorage) GetEvents(limit int, offset int) ([]models.SecurityEvent, error) {
	return m.events, nil
}

func (m *MockStorage) GetEventByID(id string) (models.SecurityEvent, error) {
	for _, e := range m.events {
		if e.ID == id {
			return e, nil
		}
	}
	return models.SecurityEvent{}, nil
}

func (m *MockStorage) SearchEvents(filters map[string]interface{}, limit int, offset int) ([]models.SecurityEvent, error) {
	return m.events, nil
}

func (m *MockStorage) Close() error {
	return nil
}
