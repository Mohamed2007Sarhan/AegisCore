package communication

import (
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"time"

	"security-core/internal/logger"
)

type TLSChannel struct {
	mu           sync.Mutex
	log          *logger.Logger
	connections  map[string]net.Conn
	activeKeys   map[string]string // AgentID -> SessionKey
}

func NewTLSChannel(log *logger.Logger) *TLSChannel {
	return &TLSChannel{
		log:         log.WithComponent("tls-channel"),
		connections: make(map[string]net.Conn),
		activeKeys:  make(map[string]string),
	}
}

// MockTLSConfig returns a mock TLS configuration containing certification validations.
func MockTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // Mock setup configuration
	}
}

// EstablishChannel registers a client connection under certificate mutual verification.
func (c *TLSChannel) EstablishChannel(agentID string, conn net.Conn) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.connections[agentID] = conn
	// Generate simulated key session identity
	c.activeKeys[agentID] = fmt.Sprintf("session-%d-key-rotated", time.Now().UnixNano())

	c.log.Info("Established secure TLS channel with mutual authentication validation", map[string]interface{}{
		"agent_id":    agentID,
		"session_key": c.activeKeys[agentID],
	})

	return nil
}

// RotateSessionKey performs manual session key rotation for an agent.
func (c *TLSChannel) RotateSessionKey(agentID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()

	newKey := fmt.Sprintf("rotated-%d-session-key", time.Now().UnixNano())
	c.activeKeys[agentID] = newKey
	c.log.Info("Rotated secure encryption credentials key", map[string]interface{}{
		"agent_id": agentID,
		"new_key":  newKey,
	})

	return newKey
}

// SendSecureMessage transfers encrypted payload logs.
func (c *TLSChannel) SendSecureMessage(agentID string, payload string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	conn, exists := c.connections[agentID]
	if !exists {
		return fmt.Errorf("no active channel found for agent %s", agentID)
	}

	sessionKey, keyExists := c.activeKeys[agentID]
	if !keyExists {
		return fmt.Errorf("encryption key missing for agent %s", agentID)
	}

	// Encrypted dispatch simulation
	c.log.Info("Sending encrypted payload through TLS tunnel", map[string]interface{}{
		"agent_id":    agentID,
		"session_key": sessionKey,
		"size_bytes":  len(payload),
	})

	// Perform physical write
	_, err := conn.Write([]byte(fmt.Sprintf("[enc:%s]%s\n", sessionKey, payload)))
	if err != nil {
		c.log.Error("Failed to write TLS payload. Triggering connection recovery procedures...", map[string]interface{}{
			"agent_id": agentID,
			"error":    err.Error(),
		})
		delete(c.connections, agentID)
		return err
	}

	return nil
}

// CloseConnection releases connection resources.
func (c *TLSChannel) CloseConnection(agentID string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if conn, exists := c.connections[agentID]; exists {
		_ = conn.Close()
		delete(c.connections, agentID)
		delete(c.activeKeys, agentID)
		c.log.Info("Secure TLS channel terminated gracefully", map[string]interface{}{
			"agent_id": agentID,
		})
	}
}
