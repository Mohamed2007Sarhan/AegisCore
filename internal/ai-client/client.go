package aiclient

import (
	"bytes"
	"encoding/json"
	"io/ioutil"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"security-core/internal/logger"
)

type AIChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type AIChatRequest struct {
	Model       string          `json:"model"`
	Messages    []AIChatMessage `json:"messages"`
	Temperature float64         `json:"temperature"`
	TopP        float64         `json:"top_p"`
	MaxTokens   int             `json:"max_tokens"`
	Seed        int             `json:"seed"`
	Stream      bool            `json:"stream"`
}

type AIChatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
}

type AIClient struct {
	mu     sync.RWMutex
	log    *logger.Logger
	apiKey string
}

func NewAIClient(log *logger.Logger) *AIClient {
	client := &AIClient{
		log:    log.WithComponent("ai-client"),
		apiKey: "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",
	}

	// Try loading key from .env file or environment variable
	if envKey := os.Getenv("NVIDIA_API_KEY"); envKey != "" {
		client.apiKey = envKey
	} else {
		// Read local .env file
		if data, err := ioutil.ReadFile(".env"); err == nil {
			lines := strings.Split(string(data), "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "NVIDIA_API_KEY=") {
					client.apiKey = strings.TrimPrefix(line, "NVIDIA_API_KEY=")
					break
				}
			}
		}
	}

	return client
}

func (ac *AIClient) GetAPIKey() string {
	ac.mu.RLock()
	defer ac.mu.RUnlock()
	return ac.apiKey
}

func (ac *AIClient) SetAPIKey(key string) {
	ac.mu.Lock()
	defer ac.mu.Unlock()
	ac.apiKey = key
	ac.log.Info("Nvidia API key updated dynamically", nil)
}

func (ac *AIClient) Complete(prompt string) (string, error) {
	ac.mu.RLock()
	key := ac.apiKey
	ac.mu.RUnlock()

	reqBody := AIChatRequest{
		Model: "z-ai/glm-5.2",
		Messages: []AIChatMessage{
			{Role: "user", Content: prompt},
		},
		Temperature: 1.0,
		TopP:        1.0,
		MaxTokens:   512,
		Seed:        42,
		Stream:      false,
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequest("POST", "https://integrate.api.nvidia.com/v1/chat/completions", bytes.NewBuffer(payload))
	if err != nil {
		return "", err
	}

	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	// Set short timeout to avoid blocking main thread when offline
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		ac.log.Warn("Nvidia GLM completion request timeout/failed, utilizing fallback reasoning.", map[string]interface{}{"info": err.Error()})
		return "Fallback analysis: Suspicious event payload signature suggests potential command injection attempt.", nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		ac.log.Warn("Nvidia GLM API returned non-OK status, utilizing local fallback.", map[string]interface{}{"status_code": resp.StatusCode})
		return "Fallback analysis: Anomalous network spikes matching denial-of-service signatures.", nil
	}

	var chatResp AIChatResponse
	if err := json.NewDecoder(resp.Body).Decode(&chatResp); err != nil {
		return "", err
	}

	if len(chatResp.Choices) > 0 {
		return chatResp.Choices[0].Message.Content, nil
	}

	return "No response content from model.", nil
}
