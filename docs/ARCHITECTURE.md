# LMD-NG — Architecture

Cross-platform malware detection system in Go: real-time file monitoring, signature scanning, and quarantine. Two-process model (DBS server + RTP client) communicating over encrypted protocol. Pure-Go signature matching — no `os/exec` in core. **Config defaults:** see `config.yaml.example` — never guess values.

---

## Module Map

```mermaid
graph LR
    subgraph cmd["cmd/lmd-ng/"]
        Main["main.go"]
        Daemon["daemon.go"]
        Scan["scan.go"]
        Update["update.go"]
        Upgrade["upgrade.go"]
        Status["status.go"]
        Version["version.go"]
        Service["service.go"]
        Quarantine["quarantine.go"]
    end

    subgraph internal["internal/"]
        Config["config/"]
        Log["log/"]
        DBS["dbs/"]
        RTP["rtp/"]
        Scanner["scanner/"]
        Monitor["monitor/"]
        Scheduler["scheduler/"]
        Updater["updater/"]
        UpgradeSvc["upgrade/"]
        QuarantineMgr["quarantine/"]
        Protocol["protocol/"]
        Notifier["notifier/"]
        ServiceMgr["service/"]
        Syslimits["syslimits/"]
        Util["util/"]
    end

    subgraph pkg["pkg/"]
        ClamAV["clamav/"]
    end

    Config --> Daemon
    Config --> Scan
    Config --> Update
    Log --> Daemon
    Log --> DBS
    Log --> RTP
    Log --> Scanner
    Log --> Monitor

    Daemon --> DBS
    Daemon --> RTP
    Daemon --> Updater
    Daemon --> Scheduler
    Daemon --> Notifier
    Daemon --> QuarantineMgr

    DBS --> Protocol
    DBS --> Scanner
    RTP --> Protocol
    RTP --> Monitor
    RTP --> QuarantineMgr
    RTP --> Scanner
    RTP --> Notifier

    Scanner --> ClamAV
    Updater --> Config
    Scheduler --> Updater
    Scheduler --> DBS
    ServiceMgr --> Daemon
    Upgrade --> UpgradeSvc
    Upgrade --> ServiceMgr
    Config --> Upgrade
    UpgradeSvc --> Config
    Status --> DBS
    Status --> Config
```

---

## 1. DBS / RTP Architecture

Two-process model: **DBS** owns signature databases and scan execution, **RTP** owns filesystem monitoring and quarantine.

```mermaid
sequenceDiagram
    participant FS as File System
    participant RTP as RTP Client
    participant DBS as DBS Server
    participant Q as Quarantine

    RTP->>FS: monitor.Start(ctx)
    FS->>RTP: FileModified event
    RTP->>RTP: debounce (500ms)
    RTP->>RTP: walker.ApplyFilters
    RTP->>DBS: ScanFile (stream chunks)
    DBS->>DBS: ScanDataWithEngines
    DBS->>RTP: ScanResult (matched=true)
    RTP->>Q: quarantine.Quarantine
    RTP->>RTP: notifier.SendQuarantineNotification
```

| Component | Package | Role |
|---|---|---|
| **DBS** | `internal/dbs/` | Signature server — holds engines, accepts scan requests, returns results |
| **RTP** | `internal/rtp/` | FS monitor — watches paths, streams changes to DBS, handles quarantine locally |
| **Scanner** | `internal/scanner/` | Engine interface + LMD/ClamAV scanners + walker + coordinator |
| **Monitor** | `internal/monitor/` | Platform-specific FS events (FSEvents macOS, fsnotify Linux/Windows) |
| **Protocol** | `internal/protocol/` | Binary wire format over TLS (unix socket or TCP) |
| **Quarantine** | `internal/quarantine/` | AES-256-GCM encrypt, POSIX metadata capture, short-ID lookup |
| **Updater** | `internal/updater/` | Download LMD/ClamAV signatures, version check, atomic install |
| **Upgrade** | `internal/upgrade/` | Binary self-upgrade — GitHub Releases API, zip extraction, platform-specific swap |
| **Scheduler** | `internal/scheduler/` | Cron-based update + scan scheduling |
| **Notifier** | `internal/notifier/` | Email (SMTP), Telegram (Bot API), Discord (webhook), Slack (incoming webhook) on quarantine events |
| **Service** | `internal/service/` | OS service install via `kardianos/service` |
| **Config** | `internal/config/` | YAML via Viper, path resolution, SIGHUP hot-reload |
| **Log** | `internal/log/` | `log/slog` + lumberjack rotation, dual stdout+file output. `InitLoggerWithPath` splits per-component logs (DBS/RTP/scan), all sharing the same rotation config |

---

## 2. Protocol (`internal/protocol/protocol.go`)

Binary wire format: `[1-byte type][4-byte length BE][payload]`

| Code | Name | Direction | Payload |
|---|---|---|---|
| 0x01 | `MsgScanRequest` | client→server | `[4-byte path len][path][8-byte filesize]` |
| 0x02 | `MsgScanChunk` | client→server | Raw bytes (≤ 32KB) |
| 0x03 | `MsgScanEnd` | client→server | Empty |
| 0x04 | `MsgScanResult` | server→client | `[1-byte matched][4-byte count][entries...]` |
| 0x05 | `MsgError` | either | UTF-8 error string |
| 0x06 | `MsgPing` | client→server | Empty |
| 0x07 | `MsgPong` | server→client | Empty |
| 0x08 | `MsgReloadSignatures` | client→server | Empty |
| 0x09 | `MsgReloadAck` | server→client | Empty |
| 0x0A | `MsgStatusRequest` | client→server | Empty |
| 0x0B | `MsgStatusResponse` | server→client | JSON-encoded `StatusData` |

**Limits:** `MaxChunkSize` = 32KB, `MaxPayloadSize` = 1MB. TLS mandatory (`tls.VersionTLS13`, mutual auth). Auto-generated certs use ECDSA P-256.

**Note:** `MsgReloadSignatures`/`MsgReloadAck` are used by `lmd-ng update` to notify a running DBS server to reload engines after signature download.

---

## 3. Scanner (`internal/scanner/`)

### SignatureEngine Interface

```go
type SignatureEngine interface {
    Scan(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error)
    Name() string
}
```

### HeuristicScanner Interface (optional)

```go
// HeuristicScanner is an optional interface for heuristic pattern matching.
// Engines implementing it are called in a separate second pass after all engines
// complete their deterministic hash-based Scan pass.
type HeuristicScanner interface {
    ScanHeuristics(ctx context.Context, r io.ReadSeeker, filePath string) ([]*ScanResult, error)
}
```

### LMDSignatureScanner

Dispatched in two passes by `ScanDataWithEngines`:

**Pass 1 — `Scan()` (deterministic, hash-only):**
MD5 → SHA256 → RFXN HDB (MD5/SHA1/SHA256 file-hash lookup) → RFXN MDB (PE section hash). Short-circuits on first match. SHA1 computed alongside MD5+SHA256 in single `io.MultiWriter` pass.

**Pass 2 — `ScanHeuristics()` (pattern-based, gated by `enabled_heuristics`):**
HEX → RFXN NDB. Only runs if no hash match was found in Pass 1. Short-circuits on first match.

| Sub-scanner | Source | Matching | Pass |
|---|---|---|---|
| **MD5** | `signatures/dat/md5*.dat` + `custom.md5` | `map[string]string` hash→name lookup | 1 (Scan) |
| **SHA256** | `signatures/dat/sha256*.dat` + `custom.sha256` | `map[string]string` hash→name lookup | 1 (Scan) |
| **RFXN HDB** | `signatures/rfxn/` via `pkg/clamav` | File-size-gated MD5/SHA1/SHA256 hash lookup | 1 (Scan) |
| **RFXN MDB** | `signatures/rfxn/` via `pkg/clamav` | PE section hash lookup (PE files only) | 1 (Scan) |
| **HEX** | `signatures/dat/hex*.dat` + `custom.hex` | `bytes.Contains` + wildcard matching (depth 256KB) | 2 (ScanHeuristics) |
| **RFXN NDB** | `signatures/rfxn/` via `pkg/clamav` | Body hex patterns (depth 256KB) | 2 (ScanHeuristics) |

**Guards:**
- `HashAllowlistPaths`: files under these prefixes skip hash detection (protects `/usr/bin/*`)
- `magic.go`: ELF/Mach-O/PE detection via `isNativeExecutable` + `isUnixTargetedSig`. On ELF/Mach-O files, only signatures with Unix prefixes (`Unix.`, `Linux.`, `Osx.`, `MacOS.`, `ELF.`, `Mach-O.`) are applied; cross-platform and Windows-specific signatures are skipped.
- HEX and NDB heuristic sub-scanners gated by `enabled_heuristics` config. Default: `["hex"]`. Add `"ndb"` to enable NDB body-pattern matching (accepts FP risk).

### ClamAVSignatureEngine

Dispatched in two passes by `ScanDataWithEngines`:

**Pass 1 — `Scan()` (deterministic, hash-only):**
Single-pass hash computation (MD5+SHA1+SHA256 via `io.MultiWriter`) → HDB lookup → PE section detection (MDB lookup for PE files only). Short-circuits on first match.

**Pass 2 — `ScanHeuristics()` (pattern-based, gated by `enabled_heuristics: ["ndb"]`):**
Reads first `clamav_hex_depth` bytes (default 64KB), runs NDB body-pattern matching. Only runs if no hash match was found in Pass 1 and `"ndb"` is in `enabled_heuristics`.

| Sub-scanner | Source | Matching | Pass | Gated By |
|---|---|---|---|---|
| **ClamAV HDB** | ClamAV CVD via `pkg/clamav` | File-size-gated MD5/SHA1/SHA256 hash lookup | 1 (Scan) | `clamav_enabled` |
| **ClamAV MDB** | ClamAV CVD via `pkg/clamav` | PE section hash lookup (PE files only) | 1 (Scan) | `clamav_enabled` |
| **ClamAV NDB** | ClamAV CVD via `pkg/clamav` | Body hex patterns (depth `clamav_hex_depth`) | 2 (ScanHeuristics) | `clamav_enabled` + `enabled_heuristics: ["ndb"]` |

### Walker (`internal/scanner/walker.go`)

Filter pipeline applied per file:

1. Resolve symlinks via recursive Lstat/Readlink chain (depth-gated by `max_symlink_depth`)
2. Skip non-regular files
3. Min/max file size check
4. Owner filters (Unix: UID/GID via `syscall.Stat_t`; Windows: no-op)
5. Scan-ignore file patterns: glob match against `filepath.Base(path)` using `scan_ignore_file_patterns` config. Extension shorthand (`.log` → `*.log`) auto-normalized. Default list covers archives, VM/disk images, logs, cache/temp, editor/system artifacts, LMD-NG internal artifacts, and office temp lock files.
6. Skip orphan inodes and system temp artifacts (Nlink==0 or `#*` in `/tmp`, `/var/tmp`)
7. Skip editor/tool lock files — `.#*` Emacs autosave and GnuPG agent lock files (silent)
8. Exclude regex check (if set)
9. Include regex check (if set)

Platform-specific: `walker_unix.go` (`applyOwnerFilters` — UID/GID), `walker_windows.go` (no-op).

---

## 4. Quarantine (`internal/quarantine/quarantine.go`)

### Flow

```mermaid
flowchart LR
    A["Capture metadata<br/>(os.Lstat)"] --> B["Generate ID<br/>(16 random bytes)"]
    B --> C{"encryption<br/>enabled?"}
    C -- Yes --> D["AES-256-GCM<br/>encrypt (single-pass)"]
    C -- No --> E["Move to<br/>quarantine dir"]
    D --> E
    E --> F["chmod 0o000<br/>(lock)"]
    F --> G["Write<br/>.metadata.json"]
```

### Metadata Structure

| Field | Source |
|---|---|
| `OriginalPath` | Source file absolute path |
| `QuarantinePath` | `<quarantine_dir>/<basename>.<32-char-hex>.quarantined` |
| `DetectionInfo` | Signature name that matched |
| `DetectionEngine` | Engine that detected (LMD/ClamAV) |
| `FileMode` | Full permission bits (including setuid/setgid/sticky) |
| `FileModeStr` | Human-readable mode string (e.g. `-rwsr-xr-x`) |
| `UID/GID` | Owner/group (Unix only; Windows: 0) |
| `Username` | Resolved username (best-effort lookup) |
| `GroupName` | Resolved group name (best-effort lookup) |
| `ModTime` | Original modification time |
| `FileSize` | Original file size |
| `QuarantinedAt` | Timestamp of when the file was quarantined |
| `EncryptionKey` | Encrypted AES file key (master key = SHA-256 of config password) |
| `Nonce` | AES-GCM nonce used for file encryption (random 12 bytes per file) |

### Restore & Export Flow

Two modes are supported by `quarantine restore <id|path>`:

- **Full restore** (default): read metadata → `chmod 0o400` to open → decrypt (if encrypted) → atomic move to the **original** path → restore POSIX attributes (mode → ownership → mtime) → **delete** the quarantine file + sidecar.
- **Export** (`--to <path>`): decrypt to a custom path for analysis → restore POSIX attributes → write a `.original-path.txt` sidecar recording the original path → **keep** the quarantine entry (evidence preserved). Used when the sample must be pulled out into a sandbox or analysis directory without losing where it came from.

### Short-ID Lookup

Minimum 4 characters. Scans `*.quarantined` files, extracts hex ID after last `.` in basename. Returns unique match or errors on ambiguity.

---

## 5. Configuration (`internal/config/`)

### Config Sections

| Section | Purpose |
|---|---|
| `app` | Base paths: signatures, clamav, quarantine, logs |
| `logging` | Level, output mode, file path, lumberjack rotation |
| `server` | Network (unix/tcp), socket path/address, backlog, connection pool, stream buffer limit, TLS |
| `quarantine` | Enabled, path, encryption toggle + key, `max_file_size` (default `20M`) |
| `monitor` | Watch paths, exclude dirs (auto-appended: sigs, clamav, quarantine, logs) |
| `scanner` | Signature path, ClamAV toggle + DB path + hex depth, file size/depth filters, max symlink depth, hex depth, CPU/concurrency limits, owner/regex filters, hash allowlist, scan-ignore patterns, enabled heuristics |
| `scheduler` | Update interval (cron), scan interval (cron) |
| `updater` | Auto-update, LMD URLs + checksum, ClamAV mirror/databases, binary auto-upgrade, release API |
| `notification` | Email (SMTP), Telegram (Bot API), Discord (webhook), Slack (incoming webhook) |

Files larger than `quarantine.max_file_size` are refused with `ErrFileTooLarge` and are **not** quarantined; the limit is enforced in `Quarantine()`, `Restore()`, and `ExportTo()`.

### Search Order

1. `--config <path>` flag (if provided)
2. Binary's directory (resolved via `os.Executable` + symlink resolution)
3. `/etc/lmd-ng/`
4. `/usr/local/etc/lmd-ng/`
5. `/usr/local/lmd-ng/`

### Hot-Reload (SIGHUP)

Daemon spawns goroutine listening for `syscall.SIGHUP`. On signal: re-read YAML via Viper → unmarshal into fresh `Config` → resolve paths → swap atomically. DBS server rebuilds engines via `EngineFactory`.

---

## 6. Notification (`internal/notifier/`)

Triggered on: **quarantine events only** (file detected + encrypted + moved).

| Provider | Implementation |
|---|---|
| **Email** | HTML email via SMTP. Subject: `[LMD-NG Alert] Malware Quarantined on <hostname>`. Two modes: direct TLS (port 465) or STARTTLS + `PlainAuth`. |
| **Telegram** | POST to `api.telegram.org/bot<token>/sendMessage`. HTML-formatted message with host, time, file path, signature name. |
| **Discord** | POST to webhook URL. Rich embed with red alert color, structured fields (host, time, file path, signature), footer, timestamp. |
| **Slack** | POST to incoming webhook URL. Block Kit layout with header, dividers, 2-column section fields, context footer. |

`MultiNotifier` checks internet connectivity before dispatch. Silently drops if offline. Aggregates errors from all providers.

---

## 7. Service (`internal/service/`)

### Components

| Service Name | Component | Description | Requires Running |
|---|---|---|---|
| `lmd-ng-dbs` | `dbs` | Database Signature Server | — |
| `lmd-ng-rtp` | `rtp` | Real-Time Protector | `dbs` |

### Startup Dependencies

When a component starts as an OS service (`daemon <comp> --service`), it verifies its required services are running before proceeding (`service.StatusService`). RTP requires DBS. A missing/stopped dependency aborts startup with an error. Combined `lmd-ng daemon` starts all components in-process, so dependencies are satisfied by construction and no inter-service check runs.

### Registry Check

Every service operation queries the OS service registry (`svc.Status()`, `ErrNotInstalled`) before acting. `uninstall`/`start`/`stop`/`restart` on a missing service return `ErrServiceNotInstalled`, and `install` on an existing one returns `ErrServiceAlreadyInstalled`; the CLI reports it and continues to the next component with exit code 0. The lookup runs before the privilege check, so a non-root user still gets "not installed".

### Install Flow

Privilege check (Unix: UID==0; Windows: `Token.IsElevated()`) → resolve executable path → build `kardianos/service.Config` with `Arguments: ["daemon", "<component>", "--service", "--config", "<cfgPath>", "--log-file", "<compLog>"]` → platform config → `svc.Install()`.

The config path and the component's default log file path are baked into the service arguments so each service starts deterministically. `service install --log-file` overrides the component log path.

### Platform Differences

| Aspect | Linux | macOS | Windows |
|---|---|---|---|
| Restart | systemd `Restart=always` | launchd `KeepAlive=true` | SCM `OnFailure=restart` |
| File limits | `LimitNOFILE=infinity` | `NumberOfFiles: 8192000` | N/A |
| Process limits | `LimitNPROC=infinity` | `NumberOfProcesses: 512` | N/A |

---

## 8. Upgrade (`internal/upgrade/`)

Platform-aware self-upgrade via GitHub Releases API.

### Flow

```mermaid
flowchart LR
    A["Query GitHub<br>Releases API"] --> B{"Version<br>changed?"}
    B -- No --> C["Exit<br>(up-to-date)"]
    B -->|"Yes / --force"| D["Download<br>zip archive"]
    D --> E["Extract<br>lmd-ng binary"]
    E --> F0["Stop services<br>(RTP→DBS)"]
    F0 --> F1["Uninstall services<br>(RTP→DBS)"]
    F1 --> F{"OS?"}
    F -- Unix --> G["Atomic inode<br>swap (rename)"]
    F -- Windows --> H["Batch trampoline<br>(copy + restart)"]
    G --> F2["Reinstall services<br>(DBS→RTP)"]
    H --> F2["Reinstall services<br>(DBS→RTP)"]
    F2 --> I["Start services<br>(DBS→RTP)"]
```

### Components

| Component | Location | Role |
|---|---|---|
| `Upgrader` | `internal/upgrade/upgrade.go` | GitHub API client, download, archive extraction |
| `copyFile` | `internal/upgrade/copy.go` | Shared cross-platform file copy (Unix fallback, Windows binary copy) |
| `ReplaceBinary` (Unix) | `internal/upgrade/upgrade_unix.go` | Atomic `os.Rename` with cross-device fallback |
| `ReplaceBinary` (Windows) | `internal/upgrade/upgrade_windows.go` | Batch trampoline: copy → wait → move → restart services → self-delete |
| CLI command | `cmd/lmd-ng/upgrade.go` | `lmd-ng upgrade [--force]` — orchestrates full upgrade flow |

### Platform Differences

| Aspect | Linux/macOS | Windows |
|---|---|---|
| Binary replacement | `os.Rename` (atomic inode swap) + `chmod 0755`. Cross-device fallback: `copyFile` | Copies new binary as `.exe.new`, writes `upgrade-finalize.bat` trampoline |
| Service restart | CLI layer calls `service.StartService()` directly after binary swap | Batch script runs `sc start` after 2s delay (wait for old process to release lock) |
| Lock handling | Old inode stays valid for running processes; new invocations use new inode | `.exe` locked by OS loader — trampoline waits, then moves over |
| Rollback | Old binary saved as `lmd-ng.old` (same directory) | No rollback — batch script moves `.new` over `.exe` |

### Config

| Field | Default | Purpose |
|---|---|---|
| `updater.auto_upgrade_binary` | `false` | Reserved for future auto-upgrade scheduling (not yet implemented) |
| `updater.release_api_url` | `https://api.github.com/repos/dimaskiddo/lmd-ng/releases/latest` | GitHub Releases API endpoint for version check |

### Archive Extraction

- **All platforms:** `zip` — finds `lmd-ng` (or `lmd-ng.exe`) binary in archive, extracts to `<basePath>/tmp/`
- Asset filename follows goreleaser conventions: `lmd-ng_<ver>_<os>_<arch>.zip`

### Version Comparison

1. Query `release_api_url` → get `tag_name` (e.g., `v0.2.0`) and `target_commitish`
2. Compare version string. If same version, compare commit hash (`sameCommit` — prefix match, min 7 chars)
3. `--force` skips comparison, proceeds directly
4. If `target_commitish` is not a hex SHA, always upgrade (better to re-download than miss update)

---

## 9. Cross-Platform Concerns

| Concern | Solution |
|---|---|
| FS monitoring | FSEvents (macOS CGO), fsnotify (Linux/Windows) |
| File ownership | `syscall.Stat_t` (Unix), no-op (Windows) |
| File paths | `filepath.Join()` everywhere — no hardcoded separators |
| Socket default | Unix socket (non-Windows), TCP (Windows) |
| Service mgmt | systemd (Linux), launchd (macOS), SCM (Windows) |
| Build | Zig CC cross-compilation via `hack/zcc.sh` |

---

## 10. Key Design Decisions

1. **No `os/exec` in core** — file traversal via `filepath.WalkDir`, monitoring via `fsnotify`/`fsevents`, signatures via Go `crypto` + `pkg/clamav`
2. **DBS/RTP split** — signature engine runs as server, monitor as client. Enables multi-host deployments, shared signature database
3. **Streaming I/O** — files read via `os.Open` + `io.Reader` in 32KB chunks. Never `os.ReadFile` on target files
4. **AES-256-GCM quarantine** — single-pass encryption (one `gcm.Seal` per file), random per-file key, master key derived from config password via SHA-256
5. **Hot-swap engines** — DBS holds engines behind `sync.RWMutex`. In-flight scans use snapshot; reload swaps atomically
6. **Two-pass short-circuit scan** — Pass 1 runs all engines' hash-based `Scan()` (deterministic, zero FP); first match returns immediately. If no hash match, Pass 2 runs all engines' `ScanHeuristics()` (heuristic, FP-prone); first match returns immediately. Hash matches always take priority over heuristic matches.
7. **PE section hash matching (MDB)** — Both engines parse PE headers on detected PE files, hash each section (MD5+SHA1+SHA256), and check against MDB signature databases. Covers packed/mutated malware where full-file hashes differ but section content signatures match.
8. **Permission resiliency** — walker never crashes on `os.ErrPermission`. Log at Warn/Debug, continue to next file
9. **Stdlib first** — minimal third-party deps. Zig CC for CGO cross-compilation, not raw gcc/clang
10. **Dual output logging** — `slog` structured logging with lumberjack rotation, simultaneous stdout + file via `io.MultiWriter`. Per-component log files via `InitLoggerWithPath`; all loggers share the config `logging` rotation settings
11. **Config paths relative to binary** — all paths resolved from binary's real directory, not CWD. Avoids ambiguity in daemon/service mode
12. **Platform-aware self-upgrade** — Linux/macOS: atomic inode rename. Windows: batch trampoline (copies new binary, exits old process, batch swaps + restarts services). Service-aware: only restarts installed services.
