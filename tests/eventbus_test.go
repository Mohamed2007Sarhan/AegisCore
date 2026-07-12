package tests

import (
	"testing"
	"time"

	"security-core/internal/eventbus"
	"security-core/internal/models"
)

func TestLocalEventBus(t *testing.T) {
	bus := eventbus.NewLocalEventBus(10)
	defer bus.Close()

	ch := bus.Subscribe()

	event := models.SecurityEvent{
		ID:          "evt-123",
		Source:      "suricata",
		EventType:   "alert",
		Severity:    "high",
		Timestamp:   time.Now(),
		Description: "Port scan attack signature matched",
		RawData:     "{}",
	}

	bus.Publish(event)

	// Consume and verify
	select {
	case received, ok := <-ch:
		if !ok {
			t.Fatal("Channel was closed prematurely")
		}
		if received.ID != event.ID {
			t.Errorf("Expected event ID %s, got %s", event.ID, received.ID)
		}
		if received.Source != event.Source {
			t.Errorf("Expected event source %s, got %s", event.Source, received.Source)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Timeout waiting for event on subscriber channel")
	}
}

func TestLocalEventBusNonBlocking(t *testing.T) {
	// Buffer size of 1
	bus := eventbus.NewLocalEventBus(1)
	defer bus.Close()

	_ = bus.Subscribe() // Subscribe but don't read to test block prevention

	event := models.SecurityEvent{
		ID:          "evt-1",
		Source:      "zeek",
		EventType:   "conn",
		Severity:    "info",
		Timestamp:   time.Now(),
		Description: "Connection log",
		RawData:     "{}",
	}

	// Publish multiple times. If it blocks, the test will hang/timeout.
	bus.Publish(event) // Fills buffer
	bus.Publish(event) // Drops event and returns immediately (non-blocking select)
	bus.Publish(event) // Drops event
}
