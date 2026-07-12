package plugins

import (
	"sync"

	"security-core/internal/logger"
)

type Plugin struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Status      string `json:"status"` // "enabled" or "disabled"
	Description string `json:"description"`
}

type PluginManager struct {
	mu      sync.RWMutex
	log     *logger.Logger
	registry map[string]Plugin
}

func NewPluginManager(log *logger.Logger) *PluginManager {
	pm := &PluginManager{
		log:      log.WithComponent("plugin-manager"),
		registry: make(map[string]Plugin),
	}

	// Bootstrap mock modular plugins
	pm.registry["siem-connector"] = Plugin{
		Name:        "SIEM Connector",
		Version:     "v1.0.4",
		Status:      "enabled",
		Description: "Streams normalized JSON alerts to external Splunk or ELK indexes.",
	}
	pm.registry["jira-ticketing"] = Plugin{
		Name:        "Jira Ticketing",
		Version:     "v2.1.0",
		Status:      "disabled",
		Description: "Automatically creates high-priority tickets on responder boards.",
	}

	return pm
}

func (pm *PluginManager) GetPlugins() []Plugin {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	list := make([]Plugin, 0, len(pm.registry))
	for _, p := range pm.registry {
		list = append(list, p)
	}
	return list
}

func (pm *PluginManager) SetPluginStatus(name, status string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if p, exists := pm.registry[name]; exists {
		p.Status = status
		pm.registry[name] = p
		pm.log.Info("Plugin operational state modified", map[string]interface{}{"plugin": name, "status": status})
	}
}
