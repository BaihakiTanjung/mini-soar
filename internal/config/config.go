// Package config reads deployment settings from the environment, mirroring the
// Python pydantic Settings defaults (app/config.py) so the same pod env keeps
// working unchanged.
package config

import (
	"net"
	"os"
	"strings"
)

type Config struct {
	DatabaseURL      string // sqlite:////data/soar.db
	VirusTotalAPIKey string
	AbuseIPDBAPIKey  string
	SlackWebhookURL  string
	PlaybookDir      string
	AuthUser         string // SOAR_AUTH_USER (consumed by the auth middleware)
	AuthPassword     string // SOAR_AUTH_PASSWORD; empty => auth disabled
	Addr             string // listen address (PORT env, default 8000)
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func Load() Config {
	return Config{
		DatabaseURL:      env("DATABASE_URL", "sqlite:////data/soar.db"),
		VirusTotalAPIKey: env("VIRUSTOTAL_API_KEY", ""),
		AbuseIPDBAPIKey:  env("ABUSEIPDB_API_KEY", ""),
		SlackWebhookURL:  env("SLACK_WEBHOOK_URL", ""),
		PlaybookDir:      env("PLAYBOOK_DIR", "./playbooks"),
		AuthUser:         env("SOAR_AUTH_USER", "admin"),
		AuthPassword:     env("SOAR_AUTH_PASSWORD", ""),
		Addr:             net.JoinHostPort("0.0.0.0", env("PORT", "8000")),
	}
}

// SQLitePath turns sqlite:////data/soar.db into /data/soar.db and
// sqlite:///./test.db into ./test.db. Any other scheme is returned verbatim —
// the store only speaks sqlite.
func (c Config) SQLitePath() string {
	return strings.TrimPrefix(c.DatabaseURL, "sqlite:///")
}
