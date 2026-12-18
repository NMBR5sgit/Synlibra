// Package config loads and validates Synlibra Core configuration.
//
// Configuration is a JSON file with strictly validated, bounded values.
// Unknown keys are rejected. Missing keys take documented defaults.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/NMBR5sgit/Synlibra/internal/canonjson"
	"github.com/NMBR5sgit/Synlibra/internal/errs"
	"github.com/NMBR5sgit/Synlibra/internal/platform"
)

// Config is the validated Core configuration.
type Config struct {
	DataDir                   string `json:"data_dir"`
	Endpoint                  string `json:"endpoint"`
	LogLevel                  string `json:"log_level"`
	LogFile                   string `json:"log_file"`
	DBBusyTimeoutMS           int    `json:"db_busy_timeout_ms"`
	MaxConnections            int    `json:"max_connections"`
	TransferLifetimeMinutes   int    `json:"transfer_lifetime_minutes"`
	IdempotencyRetentionHours int    `json:"idempotency_retention_hours"`
	FrameReadTimeoutSeconds   int    `json:"frame_read_timeout_seconds"`
	ShutdownTimeoutSeconds    int    `json:"shutdown_timeout_seconds"`
	// AllowedPeerSIDs/UIDs beyond the owning user (e.g. a service account).
	// Empty by default: only the user that owns the Core process may connect.
	AdditionalPeers []string `json:"additional_peers"`
	// Dashboard is optional organizational synchronization configuration.
	Dashboard *DashboardConfig `json:"dashboard,omitempty"`
}

// DashboardConfig configures outbound Dashboard synchronization (Phase 10).
type DashboardConfig struct {
	URL                 string `json:"url"`
	SyncIntervalSeconds int    `json:"sync_interval_seconds"`
	// TLSRootCAFile optionally pins a CA bundle (tests, private deployments).
	TLSRootCAFile string `json:"tls_root_ca_file,omitempty"`
}

// Defaults returns the default configuration for this platform.
func Defaults() Config {
	return Config{
		DataDir:                   platform.DefaultDataDir(),
		Endpoint:                  platform.DefaultEndpoint(),
		LogLevel:                  "info",
		DBBusyTimeoutMS:           5000,
		MaxConnections:            64,
		TransferLifetimeMinutes:   15,
		IdempotencyRetentionHours: 24,
		FrameReadTimeoutSeconds:   30,
		ShutdownTimeoutSeconds:    10,
	}
}

// Load reads path (if non-empty) over the defaults and validates the result.
// A missing file at an explicitly supplied path is an error.
func Load(path string) (Config, error) {
	c := Defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return c, errs.Wrap(errs.ConfigInvalid, "configuration file cannot be read", err)
		}
		if len(data) > 1<<20 {
			return c, errs.New(errs.ConfigInvalid, "configuration file too large")
		}
		if err := canonjson.Unmarshal(data, &c); err != nil {
			return c, errs.Wrap(errs.ConfigInvalid, "configuration file is not valid: "+safeJSONErr(err), err)
		}
	}
	return c, c.Validate()
}

func safeJSONErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// Validate checks every value against its permitted range.
func (c *Config) Validate() error {
	var problems []string
	bad := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	if c.DataDir == "" || !filepath.IsAbs(c.DataDir) {
		bad("data_dir must be an absolute path")
	}
	if err := platform.ValidateEndpoint(c.Endpoint); err != nil {
		bad("endpoint: %v", err)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		bad("log_level must be one of debug, info, warn, error")
	}
	if c.LogFile != "" && !filepath.IsAbs(c.LogFile) {
		bad("log_file must be an absolute path")
	}
	rng := func(name string, v, lo, hi int) {
		if v < lo || v > hi {
			bad("%s must be between %d and %d", name, lo, hi)
		}
	}
	rng("db_busy_timeout_ms", c.DBBusyTimeoutMS, 100, 60000)
	rng("max_connections", c.MaxConnections, 1, 1024)
	rng("transfer_lifetime_minutes", c.TransferLifetimeMinutes, 1, 60)
	rng("idempotency_retention_hours", c.IdempotencyRetentionHours, 24, 720)
	rng("frame_read_timeout_seconds", c.FrameReadTimeoutSeconds, 1, 300)
	rng("shutdown_timeout_seconds", c.ShutdownTimeoutSeconds, 1, 300)
	for _, p := range c.AdditionalPeers {
		if strings.TrimSpace(p) == "" {
			bad("additional_peers entries must be nonempty")
		}
	}
	if d := c.Dashboard; d != nil {
		if !strings.HasPrefix(d.URL, "https://") {
			bad("dashboard.url must be an https:// URL")
		}
		if d.SyncIntervalSeconds == 0 {
			d.SyncIntervalSeconds = 300
		}
		rng("dashboard.sync_interval_seconds", d.SyncIntervalSeconds, 10, 86400)
	}
	if len(problems) > 0 {
		return errs.New(errs.ConfigInvalid, "configuration invalid: "+strings.Join(problems, "; ")).
			WithDetails(map[string]any{"problems": problems})
	}
	return nil
}

// Durations helpers.
func (c *Config) BusyTimeout() time.Duration {
	return time.Duration(c.DBBusyTimeoutMS) * time.Millisecond
}
func (c *Config) TransferLifetime() time.Duration {
	return time.Duration(c.TransferLifetimeMinutes) * time.Minute
}
func (c *Config) IdempotencyRetention() time.Duration {
	return time.Duration(c.IdempotencyRetentionHours) * time.Hour
}
func (c *Config) FrameReadTimeout() time.Duration {
	return time.Duration(c.FrameReadTimeoutSeconds) * time.Second
}
func (c *Config) ShutdownTimeout() time.Duration {
	return time.Duration(c.ShutdownTimeoutSeconds) * time.Second
}
