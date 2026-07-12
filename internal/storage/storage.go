package storage

import (
	"security-core/internal/models"
)

// Storage defines the interface for persisting and querying security events.
type Storage interface {
	SaveEvent(event models.SecurityEvent) error
	GetEvents(limit int, offset int) ([]models.SecurityEvent, error)
	GetEventByID(id string) (models.SecurityEvent, error)
	SearchEvents(filters map[string]interface{}, limit int, offset int) ([]models.SecurityEvent, error)
	Close() error
}
