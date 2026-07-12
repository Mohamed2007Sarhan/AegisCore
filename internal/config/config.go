package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Database DatabaseConfig   `yaml:"database"`
	API      APIConfig        `yaml:"api"`
	Collectors CollectorsConfig `yaml:"collectors"`
}

type DatabaseConfig struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	DBName   string `yaml:"dbname"`
}

type APIConfig struct {
	Port           int              `yaml:"port"`
	Authentication AuthConfig       `yaml:"authentication"`
}

type AuthConfig struct {
	JWTSecret        string `yaml:"jwt_secret"`
	TokenExpiryHours int    `yaml:"token_expiry_hours"`
}

type CollectorsConfig struct {
	Suricata SuricataConfig `yaml:"suricata"`
	Zeek     ZeekConfig     `yaml:"zeek"`
	Wazuh    WazuhConfig    `yaml:"wazuh"`
	CrowdSec CrowdSecConfig `yaml:"crowdsec"`
}

type SuricataConfig struct {
	Enabled bool   `yaml:"enabled"`
	EvePath string `yaml:"eve_path"`
}

type ZeekConfig struct {
	Enabled bool   `yaml:"enabled"`
	LogDir  string `yaml:"log_dir"`
}

type WazuhConfig struct {
	Enabled    bool   `yaml:"enabled"`
	AlertsPath string `yaml:"alerts_path"`
}

type CrowdSecConfig struct {
	Enabled             bool   `yaml:"enabled"`
	LAPIURL             string `yaml:"lapi_url"`
	APIKey              string `yaml:"api_key"`
	PollIntervalSeconds int    `yaml:"poll_interval_seconds"`
}

// LoadConfig loads config from path and applies environment variables overrides.
func LoadConfig(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	var cfg Config
	decoder := yaml.NewDecoder(file)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to parse yaml config: %w", err)
	}

	// Apply defaults
	cfg.applyDefaults()

	// Apply environment variable overrides
	cfg.applyEnvOverrides()

	// Validate config parameters
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.API.Port == 0 {
		c.API.Port = 8090
	}
	if c.API.Authentication.TokenExpiryHours == 0 {
		c.API.Authentication.TokenExpiryHours = 24
	}
	if c.Database.Port == 0 {
		c.Database.Port = 5432
	}
	if c.Collectors.CrowdSec.PollIntervalSeconds == 0 {
		c.Collectors.CrowdSec.PollIntervalSeconds = 10
	}
}

func (c *Config) applyEnvOverrides() {
	if envHost := os.Getenv("DB_HOST"); envHost != "" {
		c.Database.Host = envHost
	}
	if envPort := os.Getenv("DB_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil {
			c.Database.Port = p
		}
	}
	if envUser := os.Getenv("DB_USER"); envUser != "" {
		c.Database.Username = envUser
	}
	if envPass := os.Getenv("DB_PASSWORD"); envPass != "" {
		c.Database.Password = envPass
	}
	if envName := os.Getenv("DB_NAME"); envName != "" {
		c.Database.DBName = envName
	}
	if envAPIPort := os.Getenv("API_PORT"); envAPIPort != "" {
		if p, err := strconv.Atoi(envAPIPort); err == nil {
			c.API.Port = p
		}
	}
	if envSecret := os.Getenv("JWT_SECRET"); envSecret != "" {
		c.API.Authentication.JWTSecret = envSecret
	}
}

// Validate checks configuration sanity.
func (c *Config) Validate() error {
	if c.Database.Host == "" {
		return errors.New("database host is required")
	}
	if c.Database.Port <= 0 || c.Database.Port > 65535 {
		return fmt.Errorf("invalid database port: %d", c.Database.Port)
	}
	if c.API.Port <= 0 || c.API.Port > 65535 {
		return fmt.Errorf("invalid API port: %d", c.API.Port)
	}
	if len(c.API.Authentication.JWTSecret) < 16 {
		return errors.New("api.authentication.jwt_secret must be at least 16 characters long for secure operations")
	}

	if c.Collectors.Suricata.Enabled && c.Collectors.Suricata.EvePath == "" {
		return errors.New("suricata eve_path is required when collector is enabled")
	}
	if c.Collectors.Zeek.Enabled && c.Collectors.Zeek.LogDir == "" {
		return errors.New("zeek log_dir is required when collector is enabled")
	}
	if c.Collectors.Wazuh.Enabled && c.Collectors.Wazuh.AlertsPath == "" {
		return errors.New("wazuh alerts_path is required when collector is enabled")
	}
	if c.Collectors.CrowdSec.Enabled {
		if c.Collectors.CrowdSec.LAPIURL == "" {
			return errors.New("crowdsec lapi_url is required when collector is enabled")
		}
		if c.Collectors.CrowdSec.APIKey == "" {
			return errors.New("crowdsec api_key is required when collector is enabled")
		}
	}

	return nil
}
