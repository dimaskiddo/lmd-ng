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

0. **Dependency check (service mode only):** When a component starts as an OS service (`daemon <comp> --service`), it verifies its required services are running before proceeding — RTP requires DBS when the DBS service is installed on this host (`service.RequiredServices`); a DBS that is not installed as a service is not demanded. Fails with an error (and the service manager marks it failed) if an installed dependency is not running.
1. **Config:** `config.NewConfigManager()` — search binary dir → `/etc/lmd-ng/` → `/usr/local/etc/lmd-ng/` → `/usr/local/lmd-ng/`. Resolve all paths relative to binary's directory.
2. **Logger:** `log.InitLogger()` — dual output (stdout + lumberjack file) when `output: "file"`.
3. **Ensure dirs:** Create `logs/`, `sigs/`, `quarantine/`, `clamav/` (if enabled).
4. **Build engines:** `buildEngines(cfg)` — always create `LMDSignatureScanner` (loads LMD native: MD5 + SHA256 + HEX, plus RFXN: HDB (MD5 + SHA1 + SHA256 file-hash lookup) + MDB + NDB via `pkg/clamav`). Hash-based sub-scanners (MD5, SHA256, RFXN HDB, RFXN MDB) are always active. Heuristic sub-scanners (HEX, RFXN NDB) are gated by `enabled_heuristics` config. If `clamav_enabled: true`, also create `ClamAVSignatureEngine` (HDB + MDB always active; NDB gated by `enabled_heuristics`).
5. **Start DBS:** `dbs.NewServer(cfg, engines)` — set `EngineFactory` so `update` can reload engines. `server.Serve(ctx)` enters accept loop.
6. **SIGHUP / file change:** `runWithReload()` — on SIGHUP, or when `config.yaml` changes (`watchConfig`, 1 s settle), reload and validate the config; if valid and (for a file change) different from the running one, stop the component and start it again with it, if invalid or unchanged keep running on the old one.

### 2. Signature Update (`internal/updater/updater.go`)

**LMD signatures:**
1. Fetch remote version from `signature_version_url`
3. Compare with local `<sigs_dir>/maldet.sigs.ver`
4. If different: download `.tgz` to temp file → extract entries:
   - `maldet.sigs.ver` → `<sigs_dir>/`
   - `md5v2.dat`, `sha256v2.dat`, `hex.dat` → `<sigs_dir>/dat/`
   - `rfxn.*` → `<sigs_dir>/rfxn/`
5. All writes atomic (`.tmp` + rename)
6. With `quarantine.clean: true`, the cleaner rule pack (`clean_pack_url`) is fetched after a sigpack install, and also whenever `<sigs_dir>/clean/` holds no stock rule. Its `.sha256` (or `.md5` when that is missing) must match; only `clean/<plain name>` regular files up to 64 KiB are written, mode 0644, and `custom.*` files are never touched. A failed rule download is a warning, not an update failure.
7. Scheduler calls `server.ReloadEngines()` directly after successful update (swap under `sync.RWMutex`)

**ClamAV databases** (when `clamav_update_enabled` + `clamav_enabled`):
1. Uses `If-Modified-Since` header (304 if unchanged)
2. Downloads each DB (`daily.cvd`, `main.cvd`) independently; a `.cvd` must match the MD5 in its header and carry ClamAV's digital signature of that MD5 before it replaces the old one (the loader repeats the check, and uses the `.cld` when a `.cvd` fails it)
3. User-Agent: `ClamAV/<version>` (fetched from GitHub releases API, fallback `1.5.2`)

### 3. File System Monitoring (`internal/monitor/`)

Every backend only schedules paths; nothing scans inside the event loop.

**Linux** (`monitor_linux.go`): native inotify. Each directory reports `IN_CLOSE_WRITE` (a writer finished), `IN_MODIFY` (so a writer that never closes the file is still scanned once it pauses, or after `max_wait`), `IN_MOVED_TO` (renamed into place), `IN_CREATE` (a hard-linked or `O_TMPFILE` file that arrives whole is scanned too) and `IN_MOVED_FROM`; the coalescer turns a run of events into one scan. A new directory is watched first and then scanned (`mv kit/ /var/www/` emits no per-file events). When events are lost (kernel queue overflow, or the coalescer full) the trees are re-checked, at most once a minute, for files whose ctime is newer than the last good read. Falls back to fsnotify if inotify cannot start; running out of watches logs how to raise `fs.inotify.max_user_watches`.

**macOS** (`monitor_darwin.go`, FSEvents): buffered event channels (8192) prevent GCD deadlocks; stream channels are multiplexed into one.

**Windows / fallback** (`monitor_fsnotify.go`): recursive walk adds each directory; new directories are added at runtime.

**Coalescer** (`coalesce.go`): a path waits `settle_time` after its last event (never longer than `max_wait`, so a file written forever is still scanned). A change during a scan marks the path dirty and it is scanned once more, so the final content is always checked. At most `max_pending` paths wait; extra events are counted and logged.

**Worker** (`processPath`): feeds the burst check, waits while `max_load` is exceeded (at most 10 s per file), then scans.

**Filtering (all backends):** quarantine artifacts, `lmd-scan-*` temp files (including archive spill files), `.#*` lock files, orphan inodes, `#<number>` events with no file behind them (the kernel's name for an `O_TMPFILE` buffer, which pagers and many tools use; a real file with such a name is still scanned), excluded dirs.

**Burst check** (`burst.go`): counts existing documents rewritten with content that no longer fits their extension (magic bytes, or text with entropy above 7.5 bits per byte), or renamed to one new ending. It alerts, once an hour at most, only when `threshold` of them occur within `window` across at least `min_dirs` folders and no package manager is working (flock on dpkg/apt/dnf/rpm locks, pacman `db.lck`, plus a 10 minute grace). System, game, cache and build folders are excluded. New files, valid re-saves and bulk uploads never count. At most 20 files per second are opened. It never scans, blocks or changes files.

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
    F --> G[Pipeline.Scan]
    G --> H[results channel]
    H --> I[collect + quarantine if matched]
```

#### Pipeline.Scan (shared by both paths)

The client first asks the server to open the file itself (`MsgScanPathRequest`) when the socket is a local unix socket, so nothing is copied or encrypted on the way; over TCP, or if the server cannot see the path, the file is streamed. Before scanning, DBS answers from its clean-file cache when the file is unchanged (same inode, size, mtime and ctime) since the last scan under the same signatures.

Order: allowlist, hash pass, archive pass, heuristic pass. Digests are computed once for all engines, only for the hash algorithms some loaded store has signatures for.

Two-pass architecture: Pass 1 runs all engines' hash-based `Scan()` (deterministic, zero FP), then Pass 2 runs `ScanHeuristics()` on engines implementing `HeuristicScanner` (pattern-based, FP-prone, config-gated). Hash matches always take priority. Between them, an archive is opened and each file in it goes through both passes; a small archive's own bytes (up to 1 MiB) also get the pattern pass.

```mermaid
flowchart TD
    Start([Pipeline.Scan]) --> Pass1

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
- Only runs if Pass 1 found no match. For paths in `heuristic_exclude_paths` (Wine/Proton/Steam prefixes under home directories) HEX and NDB are skipped, and YARA and web-shell scoring look only at scripts
- A match on a file still identical to its dpkg, rpm or pacman package record is dropped; so are signatures in `ignore_signatures`
- Each engine must implement `HeuristicScanner` interface — engines without it are skipped
- Each engine's `ScanHeuristics()` is individually gated by `enabled_heuristics` config
- LMDSignatureScanner: HEX patterns, RFXN NDB (if `"ndb"` enabled), YARA rules (if `"yara"` enabled), then the web-shell score (if `"webshell"` enabled); one read serves all four
- ClamAVSignatureEngine: ClamAV NDB (if `"ndb"` enabled)
- Short-circuits on first detection across all engines
- If all engines error, returns aggregated error via `errors.Join`

### 5. Detection & Quarantine

1. **Match:** Engine returns `[]*ScanResult` (signature name + detection type). Hash-tier results (MD5, SHA256, `*-MD5/SHA1/SHA256`, `*-MDB`) are exact; heuristic-tier results (HEX, `*-NDB`) are pattern matches. Inside an archive the result names the archive and carries the inner path in `DetectionID`.
2. **Clean check:** If `quarantine.enabled` and `quarantine.clean` are on and every result is a pattern match whose name has a cleaner rule (never a hash hit, never inside an archive), `qm.Clean` rewrites the file with the rule, scans the copy with every engine, backs up the original encrypted, and replaces the file only if the copy is clean. It applies whatever `heuristic_action` says. Any failure leaves the file untouched and continues below. The notice reads *threat cleaned*.
3. **Quarantine check:** If `quarantine.enabled` and a hash-tier match was found (a heuristic-only match is reported and left alone unless `heuristic_action: quarantine`):
4. **Capture metadata:** `os.Lstat` (no symlink follow) — FileMode, UID/GID, ModTime, FileSize
5. **Generate ID:** 16 random bytes → 32-char hex
6. **Encrypt:** Random 32-byte AES-256-GCM key → encrypt in 64 KiB chunks (each with its own nonce, the last one flagged) → encrypt file key with master key (SHA-256 of config password)
7. **Atomic move:** `os.Rename` to quarantine dir (fallback copy+delete for cross-device)
8. **Lock:** `chmod 0o000`
9. **Sidecar:** Write `.metadata.json` (permission `0o600`)
10. **Notify:** `notifier.SendDetection()` — Email + Telegram + Discord + Slack (all gated by `enabled` config flags) + the desktop feed (`notification.desktop.enabled`; connected `lmd-ng desktop` agents show it as a popup). Sent for every detection, also when the file was not quarantined, with wording that matches the outcome (removed / cleaned / found / review suggested) and a next step. The `Limiter` drops repeats of a finding that stays on disk (24 h) and groups bursts into one summary.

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
4. If unreachable: fall back to `ScanCoordinator.StartScan` — local scan using engines directly. With `server.remote_address` set there is no fallback: the report shows the server as unreachable, with the network and certificate fixes
5. Detections in both paths go through `scanner.Respond` (quarantine when enabled, then notify)
6. The result is a status-style report (`runReport`): a spinner while scanning, then a headline, the scan details and one line for each detection (quarantined, cleaned, or only reported with the command to quarantine it). `--json`, `--verbose` and `--no-color` work as in `status`

### 7a. Command Reports (`cmd/lmd-ng/report.go`)

`upgrade`, `update`, `version`, `service`, `quarantine`, `allow`, `cert` and `scan` print their result like `status`: `runReport` starts a spinner on stderr (only on a terminal), the command adds items to a `status.Report`, `Report.Finish` sets the headline and verdict from the worst item (`Succeeded`, `Attention`, `Failed`), and the report is printed. A `Failed` report exits non-zero. Log lines of these commands go to the log file only; with `--json` stdout is pure JSON.

### 7b. Remote Client Setup

1. On the database server set `server.network: both` and `server.address: "0.0.0.0:7890"` (this host keeps the unix socket and its path scans; `tcp` alone also works), open the port in the firewall, restart DBS.
2. On the server run `lmd-ng cert issue web01`; it writes `ca.crt`, `client.crt` and `client.key` under `<certs_dir>/clients/web01` (or `--out`).
3. Copy the three files to the client host's `tls.certs_dir`.
4. On the client set `server.remote_address: "<server>:7890"`, then `lmd-ng status` (shows the server and its signature age), and `sudo lmd-ng service install` (RTP only).
5. `lmd-ng allow file <path>` on the client changes the client's own `allowlist.json`; it is sent to the server with the client's next scan (a long list goes in several frames).
6. `lmd-ng cert list` on the server shows every issued certificate. `lmd-ng cert revoke web01` refuses it from then on, within a second and without a restart, and closes a connection it already holds at its next request. A revoked client is told so in its log; to let it back, issue a new certificate. A client can scan but not reload the server, and never makes the server open files by path.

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

### 10. False Alarms (`cmd/lmd-ng/allow.go`, `internal/allowlist/`)

1. A review notice shows `lmd-ng allow file <path>`; a quarantined pattern match shows `lmd-ng quarantine restore <id> --allow`.
2. `allow file` hashes the file (SHA-256 + size). If it matches a known-malware hash signature the command refuses without `--yes`.
3. The entry is saved to `<base_path>/allowlist.json` (atomic write) and DBS is told to re-read it (`MsgReloadAllowlist`); cached clean verdicts are retired.
4. From then on that exact content is clean wherever it is, in archives too. `allow signature <glob>` hides a signature name; `allow burst <path>` excludes a folder from the document-change check; `allow list` / `allow remove <id>` undo.

### 10a. Changing Settings (`cmd/lmd-ng/config.go`, `internal/config/edit.go`)

1. `config set <setting> [value...]` checks the name against the settings table, then reads the password record (missing or damaged: it stops and points to `config set-password`) and asks for the password at a terminal (a script or pipe is refused). For `quarantine.encryption_key` it first counts the encrypted files in quarantine and refuses when there are any, unless `--force` is given.
2. A secret setting with no value asks for the value at the terminal too.
3. The value is parsed by the setting's type, written into the YAML node tree, and the whole file is loaded and validated as at startup. An invalid result is refused and the file is untouched.
4. The file is replaced atomically. The daemon's file watch sees it and reloads like a SIGHUP, so DBS and RTP pick the change up with no service restart.
5. `config get <setting>` reads the effective value (defaults included) with no password; secrets are masked.

### 11. Status and Doctor (`cmd/lmd-ng/status.go`, `doctor.go`, `internal/status/`)

`status` reads, never changes: DBS ping and counters over the socket, RTP's state file (`<base_path>/run/rtp.state.json`, refreshed every 10 s and removed on a clean stop; older than 30 s means not running), OS service state, signature age, ClamAV versions from disk, quarantine, and settings. Each problem becomes an item with a plain explanation and the command that fixes it; raw errors appear only with `--verbose`. The headline is *Protected* (DBS up), *Partly protected* (DBS up, something else failed) or *Not protected* (DBS down). `doctor` adds active checks: writes to its folders, certificate files and permissions, free space for quarantine, a real scan of a harmless file, and with `--test-notify` a test alert.

### 11b. Upload Hook Scan (`cmd/lmd-ng/hook_scan.go`)

1. The web server (ModSecurity `@inspectFile`) runs a wrapper that calls `lmd-ng hook-scan <file>` as its own user, with a client-only config: `server.remote_address` points at DBS on the loopback address, and a certificate from `lmd-ng cert issue` authenticates it. `PersistentPreRunE` of the command loads that config without creating folders or certificates, and sends nothing to the console.
2. `dbs.Client.ScanFile` sends the file to DBS, which runs the usual pipeline and the allowlist. A detection of any kind names the file as infected. There is no local fallback and no quarantine.
3. The verdict goes to stdout: `1 OK`, `0 <signature>` or `1 error: <reason>` (`0 error: ...` with `--fail-closed`) in modsec mode, always with exit 0; or `CLEAN`, `INFECTED` and `ERROR` lines with exit 0, 1 or 2 in generic mode. Each file has a timeout (30 s). Details and web server setup: [HOOKSCAN.md](HOOKSCAN.md).

### 11a. Pause and Resume Real-Time Protection (`cmd/lmd-ng/rtp_control.go`, `internal/rtp/pause.go`)

1. `rtp pause [--for D]` passes the gate (administrator rights; then the configuration password at a terminal when one is set), reads `rtp.state.json` for the running RTP's PID, and writes `<base_path>/run/rtp.pause.json` (`{pid, until, by}`, mode 0644: the trust check, not secrecy, protects it).
2. Every second the RTP stats that file. A changed file is read only when it is trusted (a root RTP refuses a file not owned by root or writable by others) and names this RTP's PID; a refused or damaged file leaves the state as it was. `scanAndAct` then returns without scanning until `until` (or until the file is removed).
3. The RTP publishes `paused` and the end time in its state file at once; the command waits up to 5 s for that and reports it. `status` shows a failed item with `sudo lmd-ng rtp resume` as the fix.
4. `rtp resume` removes the request file; the next poll resumes. A finished timed pause removes its own file. RTP start and stop remove any request, so a restart or reboot always begins protected. When a pause ends, by `rtp resume` or by its time, the watched folders are walked for files changed in the minute before the pause began or since (`Monitor.Recheck`), so nothing that changed meanwhile stays unchecked. Files skipped during a pause are not counted as scanned in `status`.

The password belongs to the config file in use: a command run with `--config` pointing at a config that has no `.lmd-ng-config` beside it is not asked. The password stops scripts and mistakes, not an administrator; a script that supplies a pseudo-terminal can still type it.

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
| ClamAV databases | `<clamav_dir>/` | `daily.cvd`, `main.cvd` |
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
| Installed DBS service not running (RTP start) | Only enforced in `--service` mode; component logs error and exits non-zero so the service manager marks it failed. With no DBS service installed, RTP starts anyway |
| Connection dropped mid-scan | Client retry loop: 2 attempts, pool drain and fresh dial on connection errors (EOF, reset, broken pipe). File-level errors and timeouts are not retried. Connections are persistent: the server serves many requests per connection (5 min idle timeout), the client health-checks pooled ones before reuse (4 min idle timeout). |
| Lock file event (`.#` files) | Filtered at monitor layer — no stat, no scan. Zero noise |
| Permission denied during walk | Log at Warn/Debug, `continue` to next file. Never abort scan |
| Quarantine encryption fails | Log error, file quarantined unencrypted (fallback to `moveFile`). Scan continues |
| SIGHUP or config file reload fails | Config rejected, the running component and its config stay active |
| `config set` value invalid | Refused with the reason; `config.yaml` is not touched |
| `config set quarantine.encryption_key` with encrypted files in quarantine | Refused with the count; `--force` saves it and warns that those files need the old key |
| `config set` run without enough rights | Refused before the password prompt, with the fix `sudo` |
| `rtp pause`, `service`, `allow`, `quarantine restore/remove`, `upgrade` without enough rights | Refused first with the fix `sudo`; with a password set and input not from a terminal, refused without a prompt |
| `rtp pause` with no running RTP | Refused with the fix `service start rtp`; no request file is written |
| Pause request untrusted, damaged, a link to another file, holding fields a request does not have, or for another PID | Logged and ignored; the current state stays |
| `config set` without a password, or input not from a terminal | Refused with the fix (`sudo lmd-ng config set-password`); nothing is changed |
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
| All scan engines failing | `Pipeline.Scan` returns aggregated error via `errors.Join`. Caller receives error and aborts |
| SIGHUP context cancellation | `runWithReload` stops the component and returns on `ctx.Done()` |
