package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/spf13/viper"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// executableDir returns the absolute directory that contains the running
// binary, following any symlinks. Falls back to the process working directory
// when the executable path cannot be determined.
func executableDir() string {
	exePath, err := os.Executable()
	if err != nil {
		// Fallback: use the current working directory
		cwd, wdErr := os.Getwd()
		if wdErr != nil {
			return "."
		}

		return cwd
	}

	// Resolve symlinks so that e.g. /usr/local/bin/lmd-ng -> /usr/local/lmd-ng/lmd-ng
	// is handled correctly.
	realPath, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		// If symlink resolution fails, use the raw executable path
		realPath = exePath
	}

	return filepath.Dir(realPath)
}

// Manager handles loading, parsing, and watching configuration.
type Manager struct {
	mu     sync.RWMutex
	Viper  *viper.Viper
	Config *Config
}

// NewConfigManager creates a new configuration manager. An explicit
// configFilePath must exist; without one the standard locations are searched
// and defaults apply when nothing is found.
func NewConfigManager(configFilePath string) (*Manager, error) {
	m := &Manager{Viper: viper.New()}

	if configFilePath != "" {
		m.Viper.SetConfigFile(configFilePath)
	} else {
		m.Viper.SetConfigName("config")
		m.Viper.SetConfigType("yaml")

		// Search order: binary's own directory first, then system-wide paths.
		// Deliberately excluded "."/CWD to avoid ambiguity when the operator
		// runs lmd-ng from an unrelated directory.
		m.Viper.AddConfigPath(executableDir())
		m.Viper.AddConfigPath("/etc/lmd-ng/")
		m.Viper.AddConfigPath("/usr/local/etc/lmd-ng/")
		m.Viper.AddConfigPath("/usr/local/lmd-ng/")
	}

	if err := m.Viper.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) {
			return nil, fmt.Errorf("failed to read config: %w", err)
		}

		log.Warn("Config file not found, using default configuration.")
	}

	cfg, err := m.load()
	if err != nil {
		return nil, err
	}

	m.Config = cfg
	return m, nil
}

// load builds a validated Config from defaults plus whatever Viper has read.
// Startup and reload share it so they cannot drift apart.
func (m *Manager) load() (*Config, error) {
	// All relative defaults are anchored at the binary's directory so lmd-ng
	// behaves the same regardless of the CWD it is invoked from.
	binDir := executableDir()

	cfg := &Config{}
	setDefaultConfig(cfg)

	cfg.App.BasePath = binDir
	cfg.App.SignaturesDir = filepath.Join(binDir, "sigs")
	cfg.App.ClamAVDir = filepath.Join(binDir, "clamav")
	cfg.App.QuarantineDir = filepath.Join(binDir, "quarantine")
	cfg.App.LogsDir = filepath.Join(binDir, "logs")

	cfg.Logging.FilePath = filepath.Join(cfg.App.LogsDir, "lmd-ng.log")

	cfg.Server.SocketPath = filepath.Join(binDir, "lmd-ng.sock")
	cfg.Server.TLS.CertsDir = filepath.Join(binDir, "certs")

	cfg.Quarantine.Path = cfg.App.QuarantineDir
	cfg.Scanner.SignaturePath = cfg.App.SignaturesDir
	cfg.Scanner.ClamAVDBPath = cfg.App.ClamAVDir

	if err := m.Viper.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// A relative BasePath from the file is resolved against the binary
	// directory, not the CWD, so it stays stable.
	if !filepath.IsAbs(cfg.App.BasePath) {
		cfg.App.BasePath = filepath.Join(binDir, cfg.App.BasePath)
	}

	if cfg.Scanner.ClamAVDBPath == "" {
		cfg.Scanner.ClamAVDBPath = cfg.App.ClamAVDir
	}

	if len(cfg.Updater.ClamAVDatabases) == 0 {
		cfg.Updater.ClamAVDatabases = slices.Clone(defaultClamAVDatabases)
	}

	cfg.ResolvePaths()

	if err := cfg.Scanner.Validate(); err != nil {
		return nil, fmt.Errorf("invalid scanner config: %w", err)
	}

	if _, err := cfg.Server.StreamBufferBytes(); err != nil {
		return nil, fmt.Errorf("invalid server config: %w", err)
	}

	if err := cfg.Quarantine.Validate(); err != nil {
		return nil, fmt.Errorf("invalid quarantine config: %w", err)
	}

	if err := cfg.Scheduler.Validate(); err != nil {
		return nil, fmt.Errorf("invalid scheduler config: %w", err)
	}

	if err := cfg.Monitor.Validate(); err != nil {
		return nil, fmt.Errorf("invalid monitor config: %w", err)
	}

	cfg.Scanner.ResolveAuto()

	cfg.excludeAppDirs()

	return cfg, nil
}

// excludeAppDirs adds the directories lmd-ng itself writes to the monitor
// exclude list, preventing recursive monitoring loops and self-scans.
func (c *Config) excludeAppDirs() {
	appDirs := []string{
		c.App.SignaturesDir,
		c.App.ClamAVDir,
		c.App.QuarantineDir,
		c.App.LogsDir,
		c.Scanner.SignaturePath,
		c.Scanner.ClamAVDBPath,
		c.Quarantine.Path,
		filepath.Dir(c.Logging.FilePath),
	}

	for _, dir := range appDirs {
		if dir == "" {
			continue
		}

		absDir, err := filepath.Abs(dir)
		if err != nil {
			continue
		}

		if !slices.Contains(c.Monitor.ExcludeDirs, absDir) {
			c.Monitor.ExcludeDirs = append(c.Monitor.ExcludeDirs, absDir)
		}
	}
}

// ReloadConfig re-reads the configuration file. A config that fails to read or
// validate leaves the running one in place.
func (m *Manager) ReloadConfig() error {
	if err := m.Viper.ReadInConfig(); err != nil {
		return fmt.Errorf("failed to reload config: %w", err)
	}

	cfg, err := m.load()
	if err != nil {
		return fmt.Errorf("invalid reloaded config: %w", err)
	}

	m.mu.Lock()
	m.Config = cfg
	m.mu.Unlock()

	log.Info("Configuration reloaded successfully")
	return nil
}

// GetConfig returns the current configuration.
func (m *Manager) GetConfig() *Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.Config
}
