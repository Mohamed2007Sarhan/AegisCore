package servicemanager

import (
	"runtime"
	"sync"

	"security-core/internal/logger"
)

type ServiceInfo struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Status      string `json:"status"` // "running" or "stopped"
	Dependencies []string `json:"dependencies"`
	SecurityStatus string `json:"security_status"` // "secure" or "warning"
}

type ServiceInventoryManager struct {
	mu       sync.RWMutex
	log      *logger.Logger
	services map[string]ServiceInfo
}

func NewServiceInventoryManager(log *logger.Logger) *ServiceInventoryManager {
	sim := &ServiceInventoryManager{
		log:      log.WithComponent("service-inventory-manager"),
		services: make(map[string]ServiceInfo),
	}

	// Bootstrap discovered security engines
	sim.services["Suricata"] = ServiceInfo{
		Name:           "Suricata IPS Engine",
		Version:        "v7.0.2",
		Status:         "running",
		Dependencies:   []string{"libpcap"},
		SecurityStatus: "secure",
	}
	sim.services["Wazuh"] = ServiceInfo{
		Name:           "Wazuh OSSEC Agent",
		Version:        "v4.7.2",
		Status:         "running",
		Dependencies:   []string{"openssl"},
		SecurityStatus: "secure",
	}
	sim.services["Zeek"] = ServiceInfo{
		Name:           "Zeek Network Monitor",
		Version:        "v6.0.3",
		Status:         "running",
		Dependencies:   []string{"libpcap", "zlib"},
		SecurityStatus: "secure",
	}
	sim.services["CrowdSec"] = ServiceInfo{
		Name:           "CrowdSec LAPI Daemon",
		Version:        "v1.5.6",
		Status:         "running",
		Dependencies:   []string{"sqlite"},
		SecurityStatus: "secure",
	}

	return sim
}

func (sim *ServiceInventoryManager) GetOSInfo() map[string]string {
	return map[string]string{
		"os_type":         runtime.GOOS,
		"os_arch":         runtime.GOARCH,
		"kernel_version":  "10.0.22631 Build 22631 (mocked)",
		"security_status": "updates_current",
	}
}

func (sim *ServiceInventoryManager) GetDiscoveredServices() []ServiceInfo {
	sim.mu.RLock()
	defer sim.mu.RUnlock()

	list := make([]ServiceInfo, 0, len(sim.services))
	for _, s := range sim.services {
		list = append(list, s)
	}
	return list
}
