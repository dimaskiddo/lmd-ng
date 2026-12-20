package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

type Config struct {
	App          AppConfig          `yaml:"app" mapstructure:"app"`
	Logging      LoggingConfig      `yaml:"logging" mapstructure:"logging"`
	Server       ServerConfig       `yaml:"server" mapstructure:"server"`
	Monitor      MonitorConfig      `yaml:"monitor" mapstructure:"monitor"`
	Quarantine   QuarantineConfig   `yaml:"quarantine" mapstructure:"quarantine"`
	Scanner      ScannerConfig      `yaml:"scanner" mapstructure:"scanner"`
	Scheduler    SchedulerConfig    `yaml:"scheduler" mapstructure:"scheduler"`
	Updater      UpdaterConfig      `yaml:"updater" mapstructure:"updater"`
	Notification NotificationConfig `yaml:"notification" mapstructure:"notification"`
}

// AppConfig holds application-wide settings.
type AppConfig struct {
	BasePath      string `yaml:"base_path" mapstructure:"base_path"`
	SignaturesDir string `yaml:"signatures_dir" mapstructure:"signatures_dir"`
	ClamAVDir     string `yaml:"clamav_dir" mapstructure:"clamav_dir"`
	QuarantineDir string `yaml:"quarantine_dir" mapstructure:"quarantine_dir"`
	LogsDir       string `yaml:"logs_dir" mapstructure:"logs_dir"`
}

// LoggingConfig holds logging-related settings.
type LoggingConfig struct {
	Level      string `yaml:"level" mapstructure:"level"`
	Output     string `yaml:"output" mapstructure:"output"`
	FilePath   string `yaml:"filepath" mapstructure:"filepath"`
	MaxSize    int    `yaml:"max_size" mapstructure:"max_size"`
	MaxBackups int    `yaml:"max_backups" mapstructure:"max_backups"`
	MaxAge     int    `yaml:"max_age" mapstructure:"max_age"`
	Compress   bool   `yaml:"compress" mapstructure:"compress"`
}

// ServerConfig holds DBS server/client connection configuration.
type ServerConfig struct {
	Network             string    `yaml:"network" mapstructure:"network"`                             // "unix", "tcp" or "both" (default: "unix")
	SocketPath          string    `yaml:"socket_path" mapstructure:"socket_path"`                     // Unix socket path
	SocketGroup         string    `yaml:"socket_group" mapstructure:"socket_group"`                   // Group that may connect to the unix socket; empty means root only
	Address             string    `yaml:"address" mapstructure:"address"`                             // TCP listen address
	SocketBacklog       int       `yaml:"socket_backlog" mapstructure:"socket_backlog"`               // Listen backlog for DBS server
	ConnectionPoolLimit int       `yaml:"connection_pool_limit" mapstructure:"connection_pool_limit"` // Max reusable connections for client
	StreamBufferLimit   string    `yaml:"stream_buffer_limit" mapstructure:"stream_buffer_limit"`     // Limit for RAM buffering before falling back to disk temp files (e.g., "10M")
	AllowPathScan       bool      `yaml:"allow_path_scan" mapstructure:"allow_path_scan"`             // Let local clients ask the server to open files itself (unix socket only)
	RemoteAddress       string    `yaml:"remote_address" mapstructure:"remote_address"`               // host:port of a DBS on another machine, or unix:<path> for one on this machine; set means this host is client-only
	TLS                 TLSConfig `yaml:"tls" mapstructure:"tls"`
}

// DefaultEncryptionKey is the shipped placeholder; anyone can derive the quarantine key from it.
const DefaultEncryptionKey = "CHANGE-THIS-TO-YOUR-SECRET-KEY"

// remoteUnixPrefix marks a remote_address that names a unix socket on this machine.
const remoteUnixPrefix = "unix:"

// Remote reports whether this host uses a database server on another machine.
func (s ServerConfig) Remote() bool { return s.RemoteAddress != "" }

// DialEndpoint is where clients connect: the remote server when one is set,
// otherwise the local endpoint, with a listen-everything host replaced by
// loopback so a server listening on 0.0.0.0 can still be reached by its own host.
func (s ServerConfig) DialEndpoint() (network, address string) {
	if path, ok := strings.CutPrefix(s.RemoteAddress, remoteUnixPrefix); ok {
		return "unix", path
	}

	if s.Remote() {
		return "tcp", s.RemoteAddress
	}

	network, address = s.Endpoint()
	if network != "tcp" {
		return network, address
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return network, address
	}

	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if ip != nil && ip.To4() == nil {
			host = "::1"
		}
	}

	return network, net.JoinHostPort(host, port)
}

// Validate checks the settings that can be wrong without any file being read.
func (s ServerConfig) Validate() error {
	if _, err := s.StreamBufferBytes(); err != nil {
		return err
	}

	if s.RemoteAddress == "" {
		return s.validateListeners()
	}

	if path, ok := strings.CutPrefix(s.RemoteAddress, remoteUnixPrefix); ok {
		if runtime.GOOS == "windows" {
			return fmt.Errorf("remote_address %q: unix sockets are not used on Windows, use host:port", s.RemoteAddress)
		}

		if !filepath.IsAbs(path) {
			return fmt.Errorf("remote_address %q needs an absolute socket path after %q", s.RemoteAddress, remoteUnixPrefix)
		}

		return nil
	}

	host, port, err := net.SplitHostPort(s.RemoteAddress)
	if err != nil || host == "" {
		return fmt.Errorf("remote_address %q must look like host:port", s.RemoteAddress)
	}

	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("remote_address %q has no valid port", s.RemoteAddress)
	}

	return nil
}

// validateListeners checks what a host that runs the server opens. A client-only
// host opens nothing, so its listener settings do not matter.
func (s ServerConfig) validateListeners() error {
	switch s.Network {
	case "", "unix", "tcp", "both":
	default:
		return fmt.Errorf("network %q is not known: use unix, tcp or both", s.Network)
	}

	if unixPath, _ := s.Listeners(); s.SocketGroup != "" && unixPath == "" {
		return fmt.Errorf("socket_group needs a unix socket, but network %q opens none here", s.Network)
	}

	return nil
}

// Endpoint returns the DBS network and address that local clients use. An
// unset network means unix, or tcp on Windows where unix sockets are not used.
// "both" is reached over the unix socket, which keeps path scans.
func (s ServerConfig) Endpoint() (network, address string) {
	network = s.Network
	if network != "tcp" && network != "unix" {
		network = "unix"
		if runtime.GOOS == "windows" {
			network = "tcp"
		}
	}

	if network == "tcp" {
		return network, s.Address
	}

	return network, s.SocketPath
}

// Listeners returns what the server opens: a unix socket path, a TCP address,
// or both. Either is empty when it is not opened.
func (s ServerConfig) Listeners() (unixPath, tcpAddr string) {
	if s.Network == "both" && runtime.GOOS != "windows" {
		return s.SocketPath, s.Address
	}

	if network, address := s.Endpoint(); network == "tcp" {
		return "", address
	}

	return s.SocketPath, ""
}

// defaultStreamBufferLimit is used when stream_buffer_limit is empty.
const defaultStreamBufferLimit = 10 << 20

// StreamBufferBytes returns stream_buffer_limit in bytes.
func (s ServerConfig) StreamBufferBytes() (int64, error) {
	if s.StreamBufferLimit == "" {
		return defaultStreamBufferLimit, nil
	}

	v, err := util.ParseSizeString(s.StreamBufferLimit)
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("invalid server.stream_buffer_limit %q", s.StreamBufferLimit)
	}

	return v, nil
}

// TLSConfig holds mutual TLS settings. TLS is always enabled.
type TLSConfig struct {
	CertFile string `yaml:"cert_file" mapstructure:"cert_file"`
	KeyFile  string `yaml:"key_file" mapstructure:"key_file"`
	CAFile   string `yaml:"ca_file" mapstructure:"ca_file"`
	AutoCert bool   `yaml:"auto_cert" mapstructure:"auto_cert"`
	CertsDir string `yaml:"certs_dir" mapstructure:"certs_dir"`

	// Client pair and expected server name: only needed with auto_cert disabled.
	ClientCertFile string `yaml:"client_cert_file" mapstructure:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file" mapstructure:"client_key_file"`
	ServerName     string `yaml:"server_name" mapstructure:"server_name"`
}

// QuarantineConfig holds quarantine-related settings.
type QuarantineConfig struct {
	Enabled bool `yaml:"enabled" mapstructure:"enabled"`
	// Clean removes the injected code from a file that has a cleaner rule,
	// after the encrypted original is safe in quarantine. It needs Enabled.
	Clean bool `yaml:"clean" mapstructure:"clean"`
	// Path is app.quarantine_dir, filled in when the config loads: the folder
	// has one setting, not two that could disagree.
	Path             string `yaml:"-" mapstructure:"-"`
	EnableEncryption bool   `yaml:"enable_encryption" mapstructure:"enable_encryption"`
	EncryptionKey    string `yaml:"encryption_key" mapstructure:"encryption_key" secret:"true"`
	MaxFileSize      string `yaml:"max_file_size" mapstructure:"max_file_size"`
}

// MonitorConfig holds file system monitoring settings.
type MonitorConfig struct {
	Paths       []string `yaml:"paths" mapstructure:"paths"`
	ExcludeDirs []string `yaml:"exclude_dirs" mapstructure:"exclude_dirs"`
	// SettleTime is how long a file must stay quiet before it is scanned, so a
	// file still being written is scanned once, when it is complete.
	SettleTime string `yaml:"settle_time" mapstructure:"settle_time"`
	// MaxWait bounds the settle delay for a file that never stops changing.
	MaxWait string `yaml:"max_wait" mapstructure:"max_wait"`
	// MaxPending caps the files waiting to be scanned; 0 is invalid.
	MaxPending int `yaml:"max_pending" mapstructure:"max_pending"`
	// Workers is the number of concurrent real-time scans; 0 follows scanner.concurrency_limit.
	Workers int `yaml:"workers" mapstructure:"workers"`
	// BurstDetection watches for many documents changing in an unusual way at once.
	BurstDetection BurstConfig `yaml:"burst_detection" mapstructure:"burst_detection"`
}

// BurstConfig controls the check for many documents changing in an unusual way
// at once (what ransomware does). It only watches and reports: it never scans,
// blocks or touches files.
type BurstConfig struct {
	Mode         string   `yaml:"mode" mapstructure:"mode"`                   // off, log or notify
	Threshold    int      `yaml:"threshold" mapstructure:"threshold"`         // suspicious file changes needed
	Window       string   `yaml:"window" mapstructure:"window"`               // ...within this time
	MinDirs      int      `yaml:"min_dirs" mapstructure:"min_dirs"`           // ...spread over this many folders
	ExcludePaths []string `yaml:"exclude_paths" mapstructure:"exclude_paths"` // places where bulk changes are normal
}

// Validate checks the burst settings.
func (b *BurstConfig) Validate() error {
	if b.Mode != "off" && b.Mode != "log" && b.Mode != "notify" {
		return fmt.Errorf("burst_detection.mode must be off, log or notify, got %q", b.Mode)
	}

	if w, err := time.ParseDuration(b.Window); err != nil || w <= 0 {
		return fmt.Errorf("burst_detection.window must be a positive duration such as \"60s\", got %q", b.Window)
	}

	if b.Threshold < 1 || b.MinDirs < 1 {
		return fmt.Errorf("burst_detection.threshold and min_dirs must be >= 1")
	}

	if _, err := util.NewPathMatcher(b.ExcludePaths); err != nil {
		return fmt.Errorf("burst_detection.exclude_paths: %w", err)
	}

	return nil
}

// Validate checks the monitor timing and sizing values.
func (mc *MonitorConfig) Validate() error {
	settle, err := time.ParseDuration(mc.SettleTime)
	if err != nil || settle <= 0 {
		return fmt.Errorf("settle_time must be a positive duration such as \"1s\", got %q", mc.SettleTime)
	}

	maxWait, err := time.ParseDuration(mc.MaxWait)
	if err != nil || maxWait < settle {
		return fmt.Errorf("max_wait must be a duration of at least settle_time (%s), got %q", mc.SettleTime, mc.MaxWait)
	}

	if mc.MaxPending < 1 {
		return fmt.Errorf("max_pending must be >= 1, got %d", mc.MaxPending)
	}

	if mc.Workers < 0 {
		return fmt.Errorf("workers must be >= 0, got %d", mc.Workers)
	}

	return mc.BurstDetection.Validate()
}

// ArchiveConfig controls scanning inside zip, tar, gzip, bzip2, xz, 7z and rar
// archives. A detection inside marks the whole archive. Password-protected
// archives and entries are skipped. The limits stop archive bombs.
type ArchiveConfig struct {
	Enabled        bool   `yaml:"enabled" mapstructure:"enabled"`
	MaxDepth       int    `yaml:"max_depth" mapstructure:"max_depth"`               // nested archives followed
	MaxEntries     int    `yaml:"max_entries" mapstructure:"max_entries"`           // files inspected per archive
	MaxEntrySize   string `yaml:"max_entry_size" mapstructure:"max_entry_size"`     // largest file inside
	MaxTotalSize   string `yaml:"max_total_size" mapstructure:"max_total_size"`     // all files inside together
	MaxRatio       int    `yaml:"max_ratio" mapstructure:"max_ratio"`               // unpacked bytes per archive byte
	Timeout        string `yaml:"timeout" mapstructure:"timeout"`                   // per archive
	MaxArchiveSize string `yaml:"max_archive_size" mapstructure:"max_archive_size"` // largest archive file; may exceed max_filesize
}

// ParsedArchive is ArchiveConfig with sizes and durations resolved.
type ParsedArchive struct {
	MaxEntrySize, MaxTotalSize, MaxArchiveSize int64
	Timeout                                    time.Duration
}

// Parsed resolves the size and duration strings.
func (a *ArchiveConfig) Parsed() (ParsedArchive, error) {
	var p ParsedArchive

	for _, f := range []struct {
		name string
		src  string
		dst  *int64
	}{
		{"max_entry_size", a.MaxEntrySize, &p.MaxEntrySize},
		{"max_total_size", a.MaxTotalSize, &p.MaxTotalSize},
		{"max_archive_size", a.MaxArchiveSize, &p.MaxArchiveSize},
	} {
		v, err := util.ParseSizeString(f.src)
		if err != nil || v < 1 {
			return p, fmt.Errorf("archive.%s must be a size such as \"50M\", got %q", f.name, f.src)
		}

		*f.dst = v
	}

	timeout, err := time.ParseDuration(a.Timeout)
	if err != nil || timeout <= 0 {
		return p, fmt.Errorf("archive.timeout must be a positive duration such as \"60s\", got %q", a.Timeout)
	}

	p.Timeout = timeout

	if a.MaxDepth < 0 || a.MaxEntries < 1 || a.MaxRatio < 1 {
		return p, fmt.Errorf("archive.max_depth must be >= 0, max_entries and max_ratio >= 1")
	}

	return p, nil
}

// ScannerConfig holds malware scanning settings.
type ScannerConfig struct {
	ClamAVEnabled   bool   `yaml:"clamav_enabled" mapstructure:"clamav_enabled"`
	ClamAVHexDepth  int    `yaml:"clamav_hex_depth" mapstructure:"clamav_hex_depth"`
	MaxFilesize     string `yaml:"max_filesize" mapstructure:"max_filesize"`
	MinFilesize     int64  `yaml:"min_filesize" mapstructure:"min_filesize"`
	MaxDepth        int    `yaml:"max_depth" mapstructure:"max_depth"`
	MaxSymlinkDepth int    `yaml:"max_symlink_depth" mapstructure:"max_symlink_depth"`
	HexDepth        int    `yaml:"hex_depth" mapstructure:"hex_depth"`
	// YARADepth is how many bytes of a file YARA rules see; rules that look at
	// filesize still get the real size.
	YARADepth        int `yaml:"yara_depth" mapstructure:"yara_depth"`
	CPULimit         int `yaml:"cpu_limit" mapstructure:"cpu_limit"`
	ConcurrencyLimit int `yaml:"concurrency_limit" mapstructure:"concurrency_limit"`
	// MaxLoad holds background scans back while the 1-minute load average per
	// core is above it (Linux only); 0 disables.
	MaxLoad float64       `yaml:"max_load" mapstructure:"max_load"`
	Archive ArchiveConfig `yaml:"archive" mapstructure:"archive"`
	// HeuristicExcludePaths lists path patterns where only hash signatures run:
	// Wine/Proton/Steam prefixes hold thousands of ordinary Windows binaries that
	// pattern signatures flag by accident. Patterns are anchored to home
	// directories on purpose: "**/.wine/**" would let an attacker dodge pattern
	// detection by naming an upload directory ".wine".
	HeuristicExcludePaths []string `yaml:"heuristic_exclude_paths" mapstructure:"heuristic_exclude_paths"`
	// IgnoreSignatures lists signature-name globs that are never reported.
	IgnoreSignatures []string `yaml:"ignore_signatures" mapstructure:"ignore_signatures"`
	// TrustSystemPackages stops pattern signatures from reporting files that a
	// system package (dpkg, rpm, pacman) installed and that still match its record.
	TrustSystemPackages bool `yaml:"trust_system_packages" mapstructure:"trust_system_packages"`
	// HeuristicAction is what happens to a file only a pattern-based rule (HEX,
	// NDB, YARA) matched: "alert" reports it and leaves it alone, "quarantine" moves it.
	HeuristicAction string `yaml:"heuristic_action" mapstructure:"heuristic_action"`
	// CacheSize is how many clean-file verdicts DBS remembers (path scans only); 0 disables.
	CacheSize    int      `yaml:"cache_size" mapstructure:"cache_size"`
	IgnoreRoot   bool     `yaml:"ignore_root" mapstructure:"ignore_root"`
	IgnoreUsers  []string `yaml:"ignore_users" mapstructure:"ignore_users"`
	IgnoreGroups []string `yaml:"ignore_groups" mapstructure:"ignore_groups"`
	IncludeRegex string   `yaml:"include_regex" mapstructure:"include_regex"`
	ExcludeRegex string   `yaml:"exclude_regex" mapstructure:"exclude_regex"`
	// HashAllowlistPaths lists path prefixes under which hash detections are suppressed.
	HashAllowlistPaths []string `yaml:"hash_allowlist_paths" mapstructure:"hash_allowlist_paths"`
	// ScanIgnoreFilePatterns lists glob patterns matching filenames to exclude.
	ScanIgnoreFilePatterns []string `yaml:"scan_ignore_file_patterns" mapstructure:"scan_ignore_file_patterns"`
	// EnabledHeuristics controls which heuristic detection methods are active.
	EnabledHeuristics []string `yaml:"enabled_heuristics" mapstructure:"enabled_heuristics"`
}

// IsHeuristicEnabled returns true if the named heuristic is in the enabled list.
func (sc *ScannerConfig) IsHeuristicEnabled(name string) bool {
	for _, h := range sc.EnabledHeuristics {
		if h == name {
			return true
		}
	}
	return false
}

// Validate checks scanner configuration values are within acceptable ranges.
// Returns an error describing the first invalid value found, or nil if all valid.
func (sc *ScannerConfig) Validate() error {
	if sc.MaxDepth < 0 {
		return fmt.Errorf("max_depth must be >= 0, got %d", sc.MaxDepth)
	}
	if sc.MaxSymlinkDepth < 0 {
		return fmt.Errorf("max_symlink_depth must be >= 0, got %d", sc.MaxSymlinkDepth)
	}
	if sc.HexDepth < 0 {
		return fmt.Errorf("hex_depth must be >= 0, got %d", sc.HexDepth)
	}
	if sc.YARADepth < 0 {
		return fmt.Errorf("yara_depth must be >= 0, got %d", sc.YARADepth)
	}
	if sc.ClamAVHexDepth < 0 {
		return fmt.Errorf("clamav_hex_depth must be >= 0, got %d", sc.ClamAVHexDepth)
	}
	if sc.CPULimit < 0 {
		return fmt.Errorf("cpu_limit must be >= 0 (0 = automatic), got %d", sc.CPULimit)
	}
	if sc.ConcurrencyLimit < 0 {
		return fmt.Errorf("concurrency_limit must be >= 0 (0 = automatic), got %d", sc.ConcurrencyLimit)
	}
	if sc.HeuristicAction != "alert" && sc.HeuristicAction != "quarantine" {
		return fmt.Errorf("heuristic_action must be \"alert\" or \"quarantine\", got %q", sc.HeuristicAction)
	}
	if sc.Archive.Enabled {
		if _, err := sc.Archive.Parsed(); err != nil {
			return err
		}
	}
	if _, err := util.NewPathMatcher(sc.HeuristicExcludePaths); err != nil {
		return fmt.Errorf("heuristic_exclude_paths: %w", err)
	}
	for _, pattern := range sc.IgnoreSignatures {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("ignore_signatures: invalid pattern %q: %w", pattern, err)
		}
	}
	if sc.CacheSize < 0 {
		return fmt.Errorf("cache_size must be >= 0 (0 = off), got %d", sc.CacheSize)
	}
	if sc.MaxLoad < 0 {
		return fmt.Errorf("max_load must be >= 0 (0 = off), got %v", sc.MaxLoad)
	}
	if sc.MinFilesize < 0 {
		return fmt.Errorf("min_filesize must be >= 0, got %d", sc.MinFilesize)
	}
	if sc.MaxFilesize != "" {
		if _, err := util.ParseSizeString(sc.MaxFilesize); err != nil {
			return fmt.Errorf("max_filesize %q is not a size such as \"20M\": %w", sc.MaxFilesize, err)
		}
	}
	return nil
}

// Timeout is remote_uri_timeout, or 30 seconds when it is not a duration.
func (uc *UpdaterConfig) Timeout() time.Duration {
	if d, err := time.ParseDuration(uc.RemoteURITimeout); err == nil && d > 0 {
		return d
	}

	return 30 * time.Second
}

// Validate rejects a log level slog would silently replace with "info".
func (lc *LoggingConfig) Validate() error {
	switch strings.ToLower(lc.Level) {
	case "debug", "info", "warn", "error":
		return nil
	}

	return fmt.Errorf("logging level %q is not debug, info, warn or error", lc.Level)
}

// Validate checks what a download is trusted with: only https carries
// signatures and releases that cannot be swapped on the way, and a database
// name becomes a file name.
func (uc *UpdaterConfig) Validate() error {
	for name, raw := range map[string]string{
		"signature_pack_url":     uc.SignaturePackURL,
		"signature_version_url":  uc.SignatureVersionURL,
		"clean_pack_url":         uc.CleanPackURL,
		"signature_checksum_url": uc.SignatureChecksumURL,
		"clamav_mirror_url":      uc.ClamAVMirrorURL,
		"release_api_url":        uc.ReleaseAPIURL,
	} {
		if raw == "" {
			continue
		}

		if u, err := url.Parse(raw); err != nil || u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("updater %s must be an https URL, got %q", name, raw)
		}
	}

	for _, db := range uc.ClamAVDatabases {
		if db == "" || db != filepath.Base(db) || db == "." || db == ".." {
			return fmt.Errorf("updater clamav_databases entry %q must be a plain file name", db)
		}
	}

	return nil
}

// Validate checks the quarantine size limit, which every quarantine relies on.
func (qc *QuarantineConfig) Validate() error {
	if v, err := util.ParseSizeString(qc.MaxFileSize); err != nil || v <= 0 {
		return fmt.Errorf("quarantine max_file_size must be a size such as \"100M\", got %q", qc.MaxFileSize)
	}

	return nil
}

// availableCPUs is how many cores this process may use: Go's own default,
// which follows a container's CPU quota. It is read at start-up, before
// lmd-ng sets GOMAXPROCS itself, so a config reload sees the same number.
var availableCPUs = runtime.GOMAXPROCS(0)

// ResolveAuto replaces the automatic values (0) with concrete ones: half the
// cores for cpu_limit, and twice cpu_limit for concurrency_limit.
func (sc *ScannerConfig) ResolveAuto() {
	numCPU := availableCPUs

	switch {
	case sc.CPULimit <= 0:
		sc.CPULimit = numCPU / 2
	case sc.CPULimit > numCPU:
		sc.CPULimit = numCPU
	}

	sc.CPULimit = max(sc.CPULimit, 1)

	if sc.ConcurrencyLimit == 0 {
		sc.ConcurrencyLimit = sc.CPULimit * 2
	}
}

// SchedulerConfig holds scheduling settings for updates and scans.
type SchedulerConfig struct {
	UpdateInterval string `yaml:"update_interval" mapstructure:"update_interval"`
	ScanInterval   string `yaml:"scan_interval" mapstructure:"scan_interval"`
}

// Validate checks that each interval is a cron schedule the scheduler accepts.
// An empty one switches that job off.
func (sc *SchedulerConfig) Validate() error {
	for name, spec := range map[string]string{"update_interval": sc.UpdateInterval, "scan_interval": sc.ScanInterval} {
		if spec == "" {
			continue
		}

		if _, err := cron.ParseStandard(spec); err != nil {
			return fmt.Errorf("%s %q is not a valid cron schedule (for example \"0 */6 * * *\"): %w", name, spec, err)
		}
	}

	return nil
}

// defaultClamAVDatabases are the containers worth downloading: bytecode.cvd
// holds only bytecode signatures, which this engine does not run.
var defaultClamAVDatabases = []string{"daily.cvd", "main.cvd"}

// UpdaterConfig holds signature and binary updater settings.
type UpdaterConfig struct {
	AutoUpdateSignatures bool   `yaml:"auto_update_signatures" mapstructure:"auto_update_signatures"`
	RemoteURITimeout     string `yaml:"remote_uri_timeout" mapstructure:"remote_uri_timeout"`
	SignaturePackURL     string `yaml:"signature_pack_url" mapstructure:"signature_pack_url"`
	SignatureVersionURL  string `yaml:"signature_version_url" mapstructure:"signature_version_url"`
	// CleanPackURL is the cleaner rule pack (sed expressions, never run as
	// scripts). Its checksum is found like the signature pack's.
	CleanPackURL string `yaml:"clean_pack_url" mapstructure:"clean_pack_url"`
	// SignatureChecksumSuffix is appended to SignaturePackURL to locate the
	// archive's checksum file on the CDN (e.g. ".sha256"). The RFXN CDN
	// publishes maldet-sigpack.tgz.sha256, so the checksum URL is derived
	// automatically and needs no manual configuration.
	SignatureChecksumSuffix string `yaml:"signature_checksum_suffix" mapstructure:"signature_checksum_suffix"`
	// SignatureChecksumURL is an explicit override for the checksum file URL
	// (one "<sha256>  <filename>" line per file). Empty (default) means the
	// checksum URL is derived from SignaturePackURL + SignatureChecksumSuffix.
	SignatureChecksumURL string   `yaml:"signature_checksum_url" mapstructure:"signature_checksum_url"`
	ClamAVUpdateEnabled  bool     `yaml:"clamav_update_enabled" mapstructure:"clamav_update_enabled"`
	ClamAVMirrorURL      string   `yaml:"clamav_mirror_url" mapstructure:"clamav_mirror_url"`
	ClamAVDatabases      []string `yaml:"clamav_databases" mapstructure:"clamav_databases"`
	ReleaseAPIURL        string   `yaml:"release_api_url" mapstructure:"release_api_url"`
}

// NotificationConfig holds notification settings.
type NotificationConfig struct {
	Email    EmailNotificationConfig    `yaml:"email" mapstructure:"email"`
	Telegram TelegramNotificationConfig `yaml:"telegram" mapstructure:"telegram"`
	Discord  DiscordNotificationConfig  `yaml:"discord" mapstructure:"discord"`
	Slack    SlackNotificationConfig    `yaml:"slack" mapstructure:"slack"`
	Desktop  DesktopNotificationConfig  `yaml:"desktop" mapstructure:"desktop"`
}

// DesktopNotificationConfig holds the settings of the desktop popups: the
// daemon offers alerts on a local socket (a named pipe on Windows) and the
// per-user `lmd-ng desktop` agent shows them.
type DesktopNotificationConfig struct {
	Enabled bool `yaml:"enabled" mapstructure:"enabled"`
	// SocketPath is where the agent connects.
	SocketPath string `yaml:"socket_path" mapstructure:"socket_path"`
	// Users lists the accounts whose agents may receive alerts besides root.
	// Alerts name files, so an empty list means administrators only.
	Users []string `yaml:"users" mapstructure:"users"`
}

// EmailNotificationConfig holds email notification settings.
type EmailNotificationConfig struct {
	Enabled       bool     `yaml:"enabled" mapstructure:"enabled"`
	SMTPHost      string   `yaml:"smtp_host" mapstructure:"smtp_host"`
	SMTPPort      int      `yaml:"smtp_port" mapstructure:"smtp_port"`
	SMTPUsername  string   `yaml:"smtp_username" mapstructure:"smtp_username"`
	SMTPPassword  string   `yaml:"smtp_password" mapstructure:"smtp_password" secret:"true"`
	SMTPUseSSLTLS bool     `yaml:"smtp_use_ssl_tls" mapstructure:"smtp_use_ssl_tls"`
	Sender        string   `yaml:"sender" mapstructure:"sender"`
	Recipients    []string `yaml:"recipients" mapstructure:"recipients"`
}

// TelegramNotificationConfig holds Telegram notification settings.
type TelegramNotificationConfig struct {
	Enabled  bool   `yaml:"enabled" mapstructure:"enabled"`
	BotToken string `yaml:"bot_token" mapstructure:"bot_token" secret:"true"`
	ChatID   string `yaml:"chat_id" mapstructure:"chat_id"`
}

// DiscordNotificationConfig holds Discord webhook notification settings.
type DiscordNotificationConfig struct {
	Enabled    bool   `yaml:"enabled" mapstructure:"enabled"`
	WebhookURL string `yaml:"webhook_url" mapstructure:"webhook_url" secret:"true"`
}

// SlackNotificationConfig holds Slack incoming webhook notification settings.
type SlackNotificationConfig struct {
	Enabled    bool   `yaml:"enabled" mapstructure:"enabled"`
	WebhookURL string `yaml:"webhook_url" mapstructure:"webhook_url" secret:"true"`
}

// setDefaultConfig sets default values for the configuration.
func setDefaultConfig(config *Config) {
	config.App.BasePath = "."
	config.App.SignaturesDir = filepath.Join(config.App.BasePath, "sigs")
	config.App.ClamAVDir = filepath.Join(config.App.BasePath, "clamav")
	config.App.QuarantineDir = filepath.Join(config.App.BasePath, "quarantine")
	config.App.LogsDir = filepath.Join(config.App.BasePath, "logs")

	config.Logging.Level = "info"
	config.Logging.Output = "file"
	config.Logging.FilePath = filepath.Join(config.App.LogsDir, "lmd-ng.log")
	config.Logging.MaxSize = 10
	config.Logging.MaxBackups = 7
	config.Logging.MaxAge = 1
	config.Logging.Compress = true

	config.Monitor.SettleTime = "1s"
	config.Monitor.MaxWait = "30s"
	config.Monitor.MaxPending = 100000
	config.Monitor.Workers = 0
	config.Monitor.BurstDetection = BurstConfig{
		Mode: "notify", Threshold: 50, Window: "60s", MinDirs: 5,
		ExcludePaths: []string{
			// Places where bulk rewrites are routine: system and packages, games, caches, build output
			"/usr/**", "/bin/**", "/sbin/**", "/lib/**", "/lib32/**", "/lib64/**", "/opt/**", "/boot/**", "/etc/**",
			"/var/lib/**", "/var/cache/**", "/var/log/**", "/snap/**",
			"/home/*/.wine/**", "/home/*/.local/share/Steam/**", "/home/*/.steam/**", "/home/*/.local/share/lutris/**",
			"/home/*/.local/share/bottles/**", "/home/*/.var/**", "/home/*/Games/**",
			"**/.cache/**", "**/.git/**", "**/node_modules/**", "**/target/**", "**/__pycache__/**",
			"**/.local/share/Trash/**", "**/*Cache*/**",
		},
	}

	config.Server.Network = "unix"
	config.Server.SocketPath = filepath.Join(config.App.BasePath, "lmd-ng.sock")
	config.Server.Address = "127.0.0.1:7890"
	config.Server.SocketBacklog = 1024
	config.Server.ConnectionPoolLimit = 256
	config.Server.StreamBufferLimit = "10M"
	config.Server.AllowPathScan = true

	config.Server.TLS.AutoCert = true
	config.Server.TLS.CertsDir = filepath.Join(config.App.BasePath, "certs")

	config.Quarantine.Enabled = true
	config.Quarantine.Clean = false
	config.Quarantine.Path = config.App.QuarantineDir
	config.Quarantine.EnableEncryption = true
	config.Quarantine.EncryptionKey = DefaultEncryptionKey
	config.Quarantine.MaxFileSize = "100M"

	switch runtime.GOOS {
	case "linux":
		config.Monitor.Paths = []string{"/home", "/var/www"}
		config.Monitor.ExcludeDirs = []string{"/proc", "/sys", "/dev"}
	case "darwin":
		config.Monitor.Paths = []string{"/Users"}
		config.Monitor.ExcludeDirs = []string{"/dev", "/System", "/Library"}
	default:
		config.Monitor.Paths = []string{}
		config.Monitor.ExcludeDirs = []string{}
	}

	config.Scanner.ClamAVEnabled = false
	config.Scanner.ClamAVHexDepth = 65536

	config.Scanner.MinFilesize = 0
	config.Scanner.MaxFilesize = "20M"
	config.Scanner.MaxDepth = 0
	config.Scanner.MaxSymlinkDepth = 0
	config.Scanner.HexDepth = 262144
	config.Scanner.YARADepth = 1 << 20
	config.Scanner.CPULimit = 0
	config.Scanner.ConcurrencyLimit = 0
	config.Scanner.MaxLoad = 1.5
	config.Scanner.HeuristicAction = "alert"
	config.Scanner.Archive = ArchiveConfig{
		Enabled: true, MaxDepth: 3, MaxEntries: 10000, MaxEntrySize: "50M", MaxTotalSize: "500M",
		MaxRatio: 100, Timeout: "60s", MaxArchiveSize: "100M",
	}
	config.Scanner.TrustSystemPackages = true
	config.Scanner.IgnoreSignatures = []string{"PUA.*"}
	config.Scanner.HeuristicExcludePaths = []string{
		// Wine, Proton, Steam, Lutris, Bottles
		"/home/*/.wine/**",
		"/home/*/.local/share/wineprefixes/**",
		"/home/*/.local/share/Steam/**",
		"/home/*/.steam/**",
		"/home/*/.local/share/lutris/**",
		"/home/*/.local/share/bottles/**",
		"/home/*/.var/app/com.valvesoftware.Steam/**",
		"/home/*/.var/app/com.usebottles.bottles/**",
		"/home/*/.var/app/net.lutris.Lutris/**",
		"/home/*/Games/**",
		"/root/.wine/**",
		"/root/.local/share/Steam/**",
		"/Users/*/.wine/**",
		"/Users/*/Library/Application Support/Steam/**",
		// System-wide Wine and sandboxed app stores
		"/usr/lib/wine/**",
		"/usr/lib/*/wine/**",
		"/usr/lib32/wine/**",
		"/usr/share/wine/**",
		"/opt/wine*/**",
		"/var/lib/flatpak/**",
		"/var/lib/snapd/**",
	}
	config.Scanner.CacheSize = 262144

	config.Scanner.IgnoreRoot = false
	config.Scanner.IgnoreUsers = []string{}
	config.Scanner.IgnoreGroups = []string{}

	config.Scanner.IncludeRegex = ""
	config.Scanner.ExcludeRegex = ""
	config.Scanner.HashAllowlistPaths = []string{}
	config.Scanner.ScanIgnoreFilePatterns = []string{
		// Archives LMD-NG cannot open; zip, tar, gz, bz2, xz, 7z and rar are scanned by content
		".arj", ".cab", ".iso",
		// VM/Disk
		".vmdk", ".vdi", ".vhd", ".vhdx", ".qcow2", ".img", ".dmg",
		// Logs
		".log", ".journal",
		// Cache/Temp
		".cache", ".tmp", ".temp",
		// Editor/System Artifacts
		".swp", ".swo", ".lock", ".pid",
		// LMD-NG Internal Artifacts
		"lmd-scan-*",
		// Office Temp Lock Files
		"~$*",
	}
	config.Scanner.EnabledHeuristics = []string{"hex", "yara", "webshell"}

	config.Scheduler.UpdateInterval = "@daily"
	config.Scheduler.ScanInterval = "@every 4h"

	config.Updater.AutoUpdateSignatures = true
	config.Updater.RemoteURITimeout = "30s"

	config.Updater.SignaturePackURL = "https://cdn.rfxn.com/downloads/maldet-sigpack.tgz"
	config.Updater.SignatureVersionURL = "https://cdn.rfxn.com/downloads/maldet.sigs.ver"
	config.Updater.CleanPackURL = "https://cdn.rfxn.com/downloads/maldet-cleanv2.tgz"
	config.Updater.SignatureChecksumSuffix = ".sha256"
	config.Updater.SignatureChecksumURL = ""

	config.Updater.ClamAVUpdateEnabled = false
	config.Updater.ClamAVMirrorURL = "https://database.clamav.net"
	config.Updater.ClamAVDatabases = slices.Clone(defaultClamAVDatabases)

	config.Updater.ReleaseAPIURL = "https://api.github.com/repos/dimaskiddo/lmd-ng/releases/latest"

	config.Notification.Email.Enabled = false
	config.Notification.Email.SMTPHost = "smtp.example.com"
	config.Notification.Email.SMTPPort = 587
	config.Notification.Email.SMTPUsername = "user@example.com"
	config.Notification.Email.SMTPPassword = "secretpassword"
	config.Notification.Email.SMTPUseSSLTLS = false
	config.Notification.Email.Sender = "lmd-ng@example.com"
	config.Notification.Email.Recipients = []string{"admin@example.com"}

	config.Notification.Telegram.Enabled = false
	config.Notification.Telegram.BotToken = "YOUR_TELEGRAM_BOT_TOKEN"
	config.Notification.Telegram.ChatID = "YOUR_TELEGRAM_CHAT_ID"

	config.Notification.Discord.Enabled = false
	config.Notification.Discord.WebhookURL = ""

	config.Notification.Slack.Enabled = false
	config.Notification.Slack.WebhookURL = ""

	config.Notification.Desktop.Enabled = false
	config.Notification.Desktop.SocketPath = filepath.Join(config.App.BasePath, "lmd-ng-alerts.sock")

	if runtime.GOOS == "windows" {
		config.Notification.Desktop.SocketPath = `\\.\pipe\lmd-ng-alerts`
	}
}

// ResolvePaths ensures all directory and file paths in the configuration
// are absolute. Any relative paths are resolved against the App.BasePath.
func (c *Config) ResolvePaths() {
	resolve := func(path *string) {
		if *path != "" && !filepath.IsAbs(*path) {
			*path = filepath.Join(c.App.BasePath, *path)
		}
	}

	resolve(&c.App.SignaturesDir)
	resolve(&c.App.ClamAVDir)
	resolve(&c.App.QuarantineDir)
	resolve(&c.App.LogsDir)

	resolve(&c.Logging.FilePath)

	resolve(&c.Server.SocketPath)
	resolve(&c.Server.TLS.CertsDir)
	resolve(&c.Server.TLS.CertFile)
	resolve(&c.Server.TLS.KeyFile)
	resolve(&c.Server.TLS.CAFile)
	resolve(&c.Server.TLS.ClientCertFile)
	resolve(&c.Server.TLS.ClientKeyFile)

	c.Quarantine.Path = c.App.QuarantineDir

	// A Windows pipe name is not a file path.
	if !strings.HasPrefix(c.Notification.Desktop.SocketPath, `\\`) {
		resolve(&c.Notification.Desktop.SocketPath)
	}
}

// ScanTempPrefix starts the name of every scan temp file, so the monitor can
// tell them from files that appeared by themselves.
const ScanTempPrefix = "lmd-scan-"

// ScanTempDir is where scans keep temp files: streamed uploads, spilled
// archive entries and the upgrade download. It is inside the application's own
// folder, not a system temp folder.
func (c *Config) ScanTempDir() string { return filepath.Join(c.App.BasePath, "tmp") }

// CleanRulesDir holds the cleaner rules, beside the signatures they belong to.
func (c *Config) CleanRulesDir() string { return filepath.Join(c.App.SignaturesDir, "clean") }

// EnsureDirectories creates all required application directories.
func EnsureDirectories(cfg *Config) error {
	type dirSpec struct {
		path string
		name string
		mode os.FileMode
	}

	dirs := []dirSpec{
		{cfg.Logging.FilePath, "logs", 0o755},
		{cfg.App.SignaturesDir, "signatures", 0o755},
		// Quarantine holds malware and wrapped keys: root only.
		{cfg.App.QuarantineDir, "quarantine", 0o700},
	}

	if cfg.Scanner.ClamAVEnabled {
		dirs = append(dirs, dirSpec{cfg.App.ClamAVDir, "clamav", 0o755})
	}

	for _, d := range dirs {
		dirPath := d.path

		// For file paths (like log filepath), extract the directory
		if d.name == "logs" {
			dirPath = filepath.Dir(dirPath)
		}

		if err := os.MkdirAll(dirPath, d.mode); err != nil {
			return fmt.Errorf("failed to create %s directory %s: %w", d.name, dirPath, err)
		}
	}

	return nil
}

// HasSignatures checks whether the LMD signature database directory contains
// any signature files. Returns true if at least one .dat file is found in
// the configured signatures path, indicating a previous successful update.
func HasSignatures(cfg *Config) bool {
	sigPath := cfg.App.SignaturesDir

	// Check for the dat/ subdirectory which contains core LMD signatures
	datDir := filepath.Join(sigPath, "dat")
	entries, err := os.ReadDir(datDir)
	if err != nil {
		// Directory doesn't exist or can't be read — no signatures
		return false
	}

	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".dat" {
			return true
		}
	}

	return false
}
