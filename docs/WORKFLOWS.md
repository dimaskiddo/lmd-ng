# LMD-NG — Workflows

Step-by-step data flow: config load → daemon startup → signature scanning → quarantine.

---

## Pipeline Overview

```mermaid
flowchart TD
    Start([lmd-ng]) --> Route{Command?}
    Route -- "daemon" --> Boot
    Route -- "scan <path>" --> ScanOnDemand
    Route -- "update" --> SigUpdate
    Route -- "service" --> ServiceMgmt
    Route -- "quarantine" --> QuarantineMgmt
    Route -- "upgrade" --> UpgradeFlow
    Route -- "status" --> StatusDisplay
    Route -- "version" --> VersionDisplay

    StatusDisplay[status] --> EndStatus([done])
    VersionDisplay[version] --> EndVersion([done])

    subgraph S1["1. Boot"]
        Boot[load config] --> InitLog[init logger]
        InitLog --> EnsureDirs[ensure directories]
        EnsureDirs --> BuildEngines[build signature engines]
        BuildEngines --> StartDBS[start DBS server]
    end

    subgraph S2["2. Daemon"]
        StartDBS --> StartRTP[start RTP client]
        StartRTP --> StartSched[start schedulers]
        StartSched --> HandleSignal[handle signals]
    end

    subgraph S3["3. Monitor"]
        HandleSignal --> Monitor[fs events]
        Monitor --> Filter[walker filters]
        Filter --> StreamToDBS[stream to DBS]
    end

    subgraph S4["4. Scan"]
        StreamToDBS --> MatchEngines[match engines]
        MatchEngines --> Result{matched?}
    end

    subgraph S5["5. Quarantine"]
        Result -- Yes --> Encrypt[AES-256-GCM encrypt]
        Encrypt --> Move[move to quarantine]
        Move --> Notify[notify]
        Result -- No --> Skip[continue]
    end

    subgraph S6["6. Update"]
        SigUpdate[check version] --> Download[download sigpack]
        Download --> Extract[extract to sigs dir]
        Extract --> ReloadEngines[reload engines]
    end

    subgraph S7["7. Upgrade"]
        UpgradeFlow[check version] --> DL[download release]
        DL --> ExtractBin[extract binary]
        ExtractBin --> StopSvc[stop services]
        StopSvc --> Replace[platform replace]
        Replace --> StartSvc[restart services]
    end
```

---

## Stage Details

### 1. Startup (`cmd/lmd-ng/main.go`, `cmd/lmd-ng/daemon.go`)

```mermaid
sequenceDiagram
    participant Daemon as Daemon
    participant FS as File System
    participant DBS
    participant RTP

    Daemon->>DBS: Serve(ctx)
    Daemon->>RTP: Start(ctx)
    Daemon->>RTP: Stop()
    Daemon->>DBS: Shutdown()
```

0. **Dependency check (service mode only):** When a component starts as an OS service (`daemon <comp> --service`), it verifies its required services are running before proceeding — RTP requires DBS. Fails with an error (and the service manager marks it failed) if a dependency is not running.
1. **Config:** `config.NewConfigManager()` — search binary dir → `/etc/lmd-ng/` → `/usr/local/etc/lmd-ng/` → `/usr/local/lmd-ng/`. Resolve all paths relative to binary's directory.
2. **Logger:** `log.InitLogger()` — dual output (stdout + lumberjack file) when `output: "file"`.
3. **Ensure dirs:** Create `logs/`, `sigs/`, `quarantine/`, `clamav/` (if enabled).
4. **Build engines:** `buildEngines(cfg)` — always create `LMDSignatureScanner` (loads LMD native: MD5 + SHA256 + HEX, plus RFXN: HDB (MD5 + SHA1 + SHA256 file-hash lookup) + MDB + NDB via `pkg/clamav`). Hash-based sub-scanners (MD5, SHA256, RFXN HDB, RFXN MDB) are always active. Heuristic sub-scanners (HEX, RFXN NDB) are gated by `enabled_heuristics` config. If `clamav_enabled: true`, also create `ClamAVSignatureEngine` (HDB + MDB always active; NDB gated by `enabled_heuristics`).
5. **Start DBS:** `dbs.NewServer(cfg, engines)` — set `EngineFactory` so `update` can reload engines. `server.Serve(ctx)` enters accept loop.
6. **SIGHUP:** `runWithReload()` — on SIGHUP reload and validate the config; if valid, stop the component and start it again with it, if invalid keep running on the old one.

### 2. Signature Update (`internal/updater/updater.go`)

**LMD signatures:**
1. Fetch remote version from `signature_version_url`
3. Compare with local `<sigs_dir>/maldet.sigs.ver`
4. If different: download `.tgz` to temp file → extract entries:
   - `maldet.sigs.ver` → `<sigs_dir>/`
   - `md5v2.dat`, `sha256v2.dat`, `hex.dat` → `<sigs_dir>/dat/`
   - `rfxn.*` → `<sigs_dir>/rfxn/`
5. All writes atomic (`.tmp` + rename)
6. Scheduler calls `server.ReloadEngines()` directly after successful update (swap under `sync.RWMutex`)

**ClamAV databases** (when `clamav_update_enabled` + `clamav_enabled`):
1. Uses `If-Modified-Since` header (304 if unchanged)
2. Downloads each DB (`daily.cvd`, `main.cvd`, `bytecode.cvd`) independently
3. User-Agent: `ClamAV/<version>` (fetched from GitHub releases API, fallback `1.5.2`)

### 3. File System Monitoring (`internal/monitor/`)

**macOS** (`monitor_darwin.go` — FSEvents):
- Pre-creates buffered event channels (8192 cap) to prevent GCD deadlocks
- Multiplexes all stream channels into single `merged` channel (4096 cap)
- Events: `ItemCreated | ItemModified | ItemRenamed` → scan

**Linux/Windows** (`monitor_other.go` — fsnotify):
- Recursive walk adds each directory to watcher individually
- New directories at runtime auto-added to watcher
- Same event filtering as macOS

**Filtering (both platforms):**
- Skip: quarantine artifacts, `lmd-scan-*` temp files, `#*` orphan temp files in system temp dirs, `.#*` lock files (Emacs/GnuPG), orphan inodes (Nlink==0), excluded dirs
- Skip: DBS scan temp files in app base tmp directory
- Directories: created dirs added to monitor, removed dirs unwatched (Linux/Windows) or logged (macOS)
- Each event handled in its own goroutine

### 4. Scan Flow

#### DBS Path (normal)

```mermaid
flowchart TD
    A[RTP callback] --> B[walker.ApplyFilters]
    B --> C[dbsClient.ScanFile]
    C --> D[send MsgScanRequest]
    D --> E[stream MsgScanChunk 32KB]
    E --> F[MsgScanEnd]
    F --> G[read MsgScanResult]
    G --> H[return results]
```

#### Local Fallback (DBS unavailable)

```mermaid
flowchart TD
    A[scan command] --> B[dbsClient.Ping]
    B -->|reachable| C[runDBSScan]
    B -->|unreachable| D[ScanCoordinator.StartScan]
    D --> E[walker.Walk]
    E --> F[per file: ScanFile]
    F --> G[ScanDataWithEngines]
    G --> H[results channel]
    H --> I[collect + quarantine if matched]
```

#### ScanDataWithEngines (shared by both paths)

Two-pass architecture: Pass 1 runs all engines' hash-based `Scan()` (deterministic, zero FP), then Pass 2 runs `ScanHeuristics()` on engines implementing `HeuristicScanner` (pattern-based, FP-prone, config-gated). Hash matches always take priority.

```mermaid
flowchart TD
    Start([ScanDataWithEngines]) --> Pass1

    subgraph Pass1["Pass 1 — Hash (deterministic, zero FP)"]
        direction LR
        E1[LMDSignatureScanner.Scan] --> E1R{match?}
        E1R -->|no| E2[ClamAVSignatureEngine.Scan]
        E2 --> E2R{match?}
    end

    E1R -->|yes| Return([return results])
    E2R -->|yes| Return

    E2R -->|no| Pass2

    subgraph Pass2["Pass 2 — Heuristic (FP-prone, config-gated)"]
        direction LR
        H1[LMDSignatureScanner.ScanHeuristics] --> H1R{match?}
        H1R -->|no| H2[ClamAVSignatureEngine.ScanHeuristics]
        H2 --> H2R{match?}
    end

    H1R -->|yes| Return
    H2R -->|yes| Return
    H2R -->|no| NoMatch([return nil, nil])
```

**Pass 1 details:**
- Each engine's `Scan()` is hash-only: MD5, SHA256, RFXN HDB (MD5 + SHA1 + SHA256), RFXN MDB (LMDSignatureScanner); ClamAV HDB, ClamAV MDB (ClamAVSignatureEngine)
- Short-circuits on first detection across all engines
- Engine errors are accumulated; if an engine errors, the next engine is tried
- ClamAVSignatureEngine is only present in the engine list when `clamav_enabled: true`

**Pass 2 details:**
- Only runs if Pass 1 found no match
- Each engine must implement `HeuristicScanner` interface — engines without it are skipped
- Each engine's `ScanHeuristics()` is individually gated by `enabled_heuristics` config
- LMDSignatureScanner: HEX patterns + RFXN NDB (if `"ndb"` enabled)
- ClamAVSignatureEngine: ClamAV NDB (if `"ndb"` enabled)
- Short-circuits on first detection across all engines
- If all engines error, returns aggregated error via `errors.Join`

### 5. Detection & Quarantine

1. **Match:** Engine returns `[]*ScanResult` (signature name + detection type)
2. **Quarantine check:** If `quarantine.enabled` and match found:
3. **Capture metadata:** `os.Lstat` (no symlink follow) — FileMode, UID/GID, ModTime, FileSize
4. **Generate ID:** 16 random bytes → 32-char hex
5. **Encrypt:** Random 32-byte AES-256-GCM key → single-pass encrypt → encrypt file key with master key (SHA-256 of config password)
6. **Atomic move:** `os.Rename` to quarantine dir (fallback copy+delete for cross-device)
7. **Lock:** `chmod 0o000`
8. **Sidecar:** Write `.metadata.json` (permission `0o600`)
9. **Notify:** `notifier.SendDetection()` — Email + Telegram + Discord + Slack (all gated by `enabled` config flags). Sent for every detection, also when the file was not quarantined.

### 6. Scheduled Scans

**UpdateScheduler** (lives with DBS):
- Cron from `scheduler.update_interval` (default `@daily`)
- Job: `updater.Update(ctx)` (30min timeout) → reload engines only when signatures changed. A source that fails is reported and does not hide another source's update.

**ScanScheduler** (lives with RTP):
- Cron from `scheduler.scan_interval` (default `@every 4h`)
- Job: walk each of `monitor.paths` with `scanner.ScanTree`, streaming every file to DBS (`concurrency_limit` at a time, 2hr timeout)
- Detections go through `scanner.Respond`: quarantine when enabled, then notify
- A run is skipped while the previous one is still going

### 7. On-Demand Scan (`cmd/lmd-ng/scan.go`)

1. Parse args: `lmd-ng scan <path>`
2. Try DBS first: `dbsClient.Ping(ctx)` (single check)
3. If reachable: `scanner.ScanTree` walks the path and streams each file via `dbsClient.ScanFile`, `concurrency_limit` at a time
4. If unreachable: fall back to `ScanCoordinator.StartScan` — local scan using engines directly
5. Detections in both paths go through `scanner.Respond` (quarantine when enabled, then notify)

### 8. Upgrade (`cmd/lmd-ng/upgrade.go`, `internal/upgrade/`)

1. **Version check:** `Upgrader.LatestVersion(ctx)` → GitHub Releases API → returns `(tag, commitish)`. Commit SHA resolved from tag via Commits API, falls back to `target_commitish` if resolution fails.
2. **Compare:** If same version + same commit → exit (up-to-date). If same version but different commit → upgrade (newer build). `--force` skips comparison entirely.
3. **Download:** `Upgrader.DownloadRelease(ctx, tag, goos, goarch)` → download zip to temp file → extract lmd-ng binary
4. **Detect services:** Check if `lmd-ng-dbs` / `lmd-ng-rtp` are installed
5. **Stop services:** Stop RTP first, then DBS (reverse dependency order). Service definitions are kept.
6. **Wait:** 1 second for services to fully exit
7. **Replace binary:** Platform-specific:
   - **Unix:** `os.Rename` old → `lmd-ng.old`, then `os.Rename` new → `lmd-ng`, `chmod 0755`. Cross-device fallback: copy to a staging file, then rename. If any step fails, `lmd-ng.old` is moved back.
   - **Windows:** Copy new binary as `lmd-ng.exe.new`, write `upgrade-finalize.bat` (absolute paths; retries the move while the old process exits; starts services; self-deletes)
8. **Start services:** Start DBS first, then RTP (after 1s delay). On Windows the batch file does this after the swap. If the binary replacement failed, the services are started again on the old binary and the command exits non-zero.

---

### 9. Quarantine Management (`cmd/lmd-ng/quarantine.go`, `internal/quarantine/`)

Manual quarantine lifecycle via CLI:

1. **List:** `quarantine list` → `qm.List(ctx)` → returns entries (ID, original path, detection, mode, owner, timestamps).
2. **Add:** `quarantine add <file>` → `qm.Quarantine(ctx, file, ...)` → move + encrypt + capture metadata + lock.
3. **Restore:** `quarantine restore <id|path> [--force]` → `qm.Restore(ctx, qp, force)` → refuse symlinked target/parent, or an existing file without `--force` → decrypt per the metadata → write through an exclusive temp file beside the target → rename into place → restore POSIX attrs → remove quarantine entry.
4. **Export:** `quarantine restore <id|path> --to <path> [--force]` → `qm.ExportTo(ctx, qp, dest, force)` → decrypt to custom path → write `.original-path.txt` note → **keep** the quarantine entry (evidence preserved).
5. **Remove:** `quarantine remove <id|path> --force` → `qm.Remove(ctx, qp)` → permanently delete the entry and its metadata.

---

## File Naming Conventions

| File | Location | Pattern |
|---|---|---|
| Config file | project root | `config.yaml` |
| Config example | project root | `config.yaml.example` |
| Binary | `dist/` | `lmd-ng` |
| LMD signatures | `<sigs_dir>/dat/` | `md5v2.dat`, `sha256v2.dat`, `hex.dat` |
| RFXN signatures | `<sigs_dir>/rfxn/` | `rfxn.*` |
| LMD version | `<sigs_dir>/` | Filename derived from `signature_version_url` (canonical name inside tarball: `maldet.sigs.ver`) |
| ClamAV databases | `<clamav_dir>/` | `daily.cvd`, `main.cvd`, `bytecode.cvd` |
| Quarantined file | `<quarantine_dir>/` | `<basename>.<32-char-hex>.quarantined` |
| Quarantine metadata | `<quarantine_dir>/` | `<basename>.<32-char-hex>.quarantined.metadata.json` |
| TLS certificates | `<base_path>/certs/` | `ca.crt`, `ca.key`, `server.crt`, `server.key`, `client.crt`, `client.key` (auto-generated) |
| Log file | `<logs_dir>/` | `lmd-ng.log` |
| Unix socket | Configurable via `server.socket_path` | Default: `<base_path>/lmd-ng.sock` |

---

## Error Recovery

| Scenario | Recovery |
|---|---|
| DBS unreachable from RTP | `WaitForServer` retries 30×2s, blocks startup until DBS online |
| Service dependency missing (RTP without DBS) | Only enforced in `--service` mode; component logs error and exits non-zero so the service manager marks it failed |
| Connection dropped mid-scan | Client retry loop: 2 attempts, pool drain and fresh dial on connection errors (EOF, reset, broken pipe). File-level errors and timeouts are not retried. Connections are persistent: the server serves many requests per connection (5 min idle timeout), the client health-checks pooled ones before reuse (4 min idle timeout). |
| Lock file event (`.#` files) | Filtered at monitor layer — no stat, no scan. Zero noise |
| Permission denied during walk | Log at Warn/Debug, `continue` to next file. Never abort scan |
| Quarantine encryption fails | Log error, file quarantined unencrypted (fallback to `moveFile`). Scan continues |
| SIGHUP reload fails | Config rejected, the running component and its config stay active |
| Signature download fails | Log error, existing signatures remain. Update skipped |
| Notification provider unreachable | Each provider has its own timeout and its error is logged; the others still send. Shutdown is never blocked by a hung provider |
| Symlink in walk path | Resolved via `filepath.EvalSymlinks` on root; symlinks resolved to true target path via recursive Lstat/Readlink chain (depth-gated by `max_symlink_depth`); skipped if depth exceeded or target not regular file |
| Cross-device quarantine move | Falls back to copy+delete when `os.Rename` returns `EXDEV` |
| Upgrade download fails | Log error, exit 1. No binary modified |
| Upgrade service stop fails | Log warning, continue. Binary still replaced |
| Service command on a service that is not installed (or install on an installed one) | Reported and skipped, exit 0; remaining components still processed |
| Upgrade binary replace fails | Log error, exit 1. Old binary backed up as `.old` |
| Engine creation failure at startup | `buildEngines()` returns error → `os.Exit(1)` |
| ClamAV engine creation failure | Logged as warning, ClamAV engine skipped. Scan continues without ClamAV signatures |
| DBS client creation failure for scan scheduler | `os.Exit(1)` — scan scheduler cannot function without DBS client |
| All scan engines failing | `ScanDataWithEngines` returns aggregated error via `errors.Join`. Caller receives error and aborts |
| SIGHUP context cancellation | `runWithReload` stops the component and returns on `ctx.Done()` |
