package tests

import (
	"testing"

	"security-core/internal/config"
)

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(c *config.Config)
		wantErr bool
	}{
		{
			name: "Valid Config",
			setup: func(c *config.Config) {
				c.Database.Host = "localhost"
				c.Database.Port = 5432
				c.API.Port = 8080
				c.API.Authentication.JWTSecret = "secure-jwt-key-16-characters-long"
			},
			wantErr: false,
		},
		{
			name: "Empty DB Host",
			setup: func(c *config.Config) {
				c.Database.Host = ""
				c.Database.Port = 5432
				c.API.Port = 8080
				c.API.Authentication.JWTSecret = "secure-jwt-key-16-characters-long"
			},
			wantErr: true,
		},
		{
			name: "Invalid DB Port",
			setup: func(c *config.Config) {
				c.Database.Host = "localhost"
				c.Database.Port = 99999
				c.API.Port = 8080
				c.API.Authentication.JWTSecret = "secure-jwt-key-16-characters-long"
			},
			wantErr: true,
		},
		{
			name: "Weak JWT Secret",
			setup: func(c *config.Config) {
				c.Database.Host = "localhost"
				c.Database.Port = 5432
				c.API.Port = 8080
				c.API.Authentication.JWTSecret = "weak"
			},
			wantErr: true,
		},
		{
			name: "Enabled Suricata Missing Path",
			setup: func(c *config.Config) {
				c.Database.Host = "localhost"
				c.Database.Port = 5432
				c.API.Port = 8080
				c.API.Authentication.JWTSecret = "secure-jwt-key-16-characters-long"
				c.Collectors.Suricata.Enabled = true
				c.Collectors.Suricata.EvePath = ""
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &config.Config{}
			tt.setup(c)
			err := c.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
