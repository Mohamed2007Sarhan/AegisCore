package eventbus

import (
	"sync"

	"security-core/internal/models"
)

// EventBus defines the interface for publishing and subscribing to security events.
type EventBus interface {
	Publish(event models.SecurityEvent)
	Subscribe() <-chan models.SecurityEvent
	Close()
}

// LocalEventBus implements an asynchronous in-memory event bus.
type LocalEventBus struct {
	mu          sync.RWMutex
	subscribers []chan models.SecurityEvent
	closed      bool
	bufferSize  int
}

// NewLocalEventBus creates a new instance of LocalEventBus with a specified buffer size per subscriber.
func NewLocalEventBus(bufferSize int) *LocalEventBus {
	if bufferSize <= 0 {
		bufferSize = 1000 // Default safe buffer size for traffic spikes
	}
	return &LocalEventBus{
		subscribers: make([]chan models.SecurityEvent, 0),
		bufferSize:  bufferSize,
	}
}

// Subscribe creates a new buffered channel, registers it as a subscriber, and returns it.
func (b *LocalEventBus) Subscribe() <-chan models.SecurityEvent {
	b.mu.Lock()
	defer b.mu.Unlock()

	ch := make(chan models.SecurityEvent, b.bufferSize)
	b.subscribers = append(b.subscribers, ch)
	return ch
}

// Publish broadcasts the security event to all registered subscribers.
func (b *LocalEventBus) Publish(event models.SecurityEvent) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed {
		return
	}

	for _, ch := range b.subscribers {
		// Non-blocking channel write to prevent a slow consumer from blocking the entire bus
		select {
		case ch <- event:
		default:
			// Buffer full, drop or telemetry log
		}
	}
}

// Close gracefully closes all subscriber channels.
func (b *LocalEventBus) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return
	}

	b.closed = true
	for _, ch := range b.subscribers {
		close(ch)
	}
}
