package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"sync"

	"security-core/internal/logger"
)

type SecretManager struct {
	mu         sync.RWMutex
	log        *logger.Logger
	keyStore   map[string]string // alias -> encrypted secret hex
	masterKey  []byte
	webhooks   []string // registered webhook endpoints
}

func NewSecretManager(log *logger.Logger) *SecretManager {
	// 32-byte key for AES-256
	key := []byte("aegiscore-secret-key-32bytes-12")
	return &SecretManager{
		log:       log.WithComponent("secrets-manager"),
		keyStore:  make(map[string]string),
		masterKey: key,
		webhooks:  make([]string, 0),
	}
}

func (sm *SecretManager) EncryptSecret(alias, plaintext string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	block, err := aes.NewCipher(sm.masterKey)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	sm.keyStore[alias] = hex.EncodeToString(ciphertext)
	
	sm.log.Info("Encrypted secret saved in vault", map[string]interface{}{"alias": alias})
	return nil
}

func (sm *SecretManager) DecryptSecret(alias string) (string, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	encHex, exists := sm.keyStore[alias]
	if !exists {
		return "", errors.New("secret not found in vault")
	}

	ciphertext, err := hex.DecodeString(encHex)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(sm.masterKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return "", errors.New("ciphertext too short")
	}

	nonce, actualCipher := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, actualCipher, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

// Webhook management helpers
func (sm *SecretManager) AddWebhook(url string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.webhooks = append(sm.webhooks, url)
	sm.log.Info("Webhook target registered", map[string]interface{}{"endpoint": url})
}

func (sm *SecretManager) GetWebhooks() []string {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.webhooks
}
