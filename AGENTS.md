# LMD-NG — Agent Instructions

Rewrite Linux Malware Detect (LMD/Maldet) from Bash into a modern Golang application. Never guess legacy logic — ask when ambiguous.

---

## Workflow Rules

1. Read `TASKS.md` and project docs before every session to orient to current state.
2. Never rework items marked `[x]` in `TASKS.md` unless explicitly instructed.
3. Update `TASKS.md` immediately after completing a task.
4. Never attempt to write the entire codebase in a single response.

## Skills & Caveman Mode

- **GLOBAL:** All prompts processed as if `"Use caveman mode full"` is injected.
- Before ANY coding task, invoke and read: `using-superpowers`, `karpathy-guidelines`, `caveman`.
- Use `using-superpowers` to route to other relevant skills per task.

---

## Architecture

| Component | Role |
|---|---|
| **DBS** | Database Signature Server — TCP/TLS daemon holding signature engines in memory, streams scan requests from clients |
| **RTP** | Real-Time Protector — file system monitor client, streams changed files to DBS for matching, handles quarantine locally |
| **Scanner** | Core engine: `SignatureEngine` interface + optional `HeuristicScanner`, orchestrated by `scanner.Pipeline` (allowlist, hash pass, archive pass via `pkg/archive`, heuristic pass; heuristic matches (HEX, NDB, YARA, web-shell score) are never auto-quarantined unless `heuristic_action: quarantine`; trusted zones skip the HEX and NDB patterns but still look at scripts with YARA and web-shell scoring; system-package files that still match their package record skip the heuristic pass; `hash_allowlist_paths` applies to every engine). `LMDSignatureScanner` (LMD native MD5/SHA256/HEX + RFXN HDB/MDB/NDB + YARA rules + web-shell scoring), `ClamAVSignatureEngine` (ClamAV CVD HDB/MDB/NDB), `Walker`, `ScanCoordinator` |
| **Monitor** | Platform-specific FS events: native inotify (close-after-write and modify, settled by the coalescer) on Linux with fsnotify fallback, FSEvents on macOS, fsnotify on Windows. A coalescer scans each file once after it settles; `burst.go` warns (alert only) when many existing documents change in an unusual way |
| **Scheduler** | Cron-based update + scan scheduling via `robfig/cron/v3` |
| **Updater** | Downloads LMD signature packs (.tar.gz), the maldet cleaner rule pack (checksummed, `clean/<name>` entries only, `custom.*` never overwritten) and ClamAV CVD databases; version checking, atomic writes |
| **Quarantine** | Chunked AES-256-GCM (64 KiB chunks, streamed), POSIX metadata capture/restore, short-ID lookup; `Clean` swaps in a disinfected copy and keeps the encrypted original as a backup |
| **Disinfect** | `pkg/disinfect`: maldet cleaner rules (`<sigs>/clean/<signature>`, `custom.<signature>`) read as data, never run. Only the `sed` expressions `s/RE/TEXT/[g]`, `/RE/d` and `/RE/,/RE/d` are understood and applied natively (GNU BRE to POSIX ERE); a rule using anything else is skipped with a warning. With `quarantine.clean: true` `scanner.Respond` cleans a file whose pattern-only detection (HEX, NDB, YARA; never a hash hit) names a rule, whatever `heuristic_action` says, rescans the copy with every engine, and only then replaces the file; otherwise it falls back to the usual quarantine or alert |
| **Protocol** | Custom binary wire protocol: `[1-byte type][4-byte length][payload]` over TLS (mutual). `server.remote_address` makes a host client-only: it dials a DBS elsewhere with a certificate from `lmd-ng cert issue`, keeps no signatures, never falls back to local scanning, and sends its own allowlist per connection (`MsgClientAllowlistDigest` first, then `MsgClientAllowlist`, in `MsgClientAllowlistPart` pieces when over one frame; `unix:<path>` in `remote_address` is a hook on the server's own host). `server.network: both` listens on the unix socket and TCP; `server.socket_group` lets a group onto the socket. Reloads and path scans are for trusted peers only (root or the server's user on the unix socket, or this host's own certificate on loopback TCP). `cert revoke` cuts a client off within a second |
| **Notifier** | `Notifier` interface + MultiNotifier + `Limiter` (repeat filter, burst summary); calm wording, tone follows the detection tier; Email (SMTP), Telegram (Bot API), Discord (webhook), Slack (incoming webhook), Desktop (local socket feed, shown by the per-user `lmd-ng desktop` agent) |
| **Service** | OS service install/uninstall via `kardianos/service` — `dbs` and `rtp` as separate services with a startup order (RTP waits for DBS when the DBS service is installed on this host; `service.RequiredServices`, `Wants=` under systemd); every operation checks the service registry first and skips (exit 0) when not installed / already installed; verified via `StatusService` when a component starts as a service (`--service`) |
| **Upgrade** | Binary self-upgrade — GitHub Releases API, platform-specific swap (Unix: atomic rename; Windows: batch trampoline) |
| **Config** | Viper YAML config, path resolution, reload on SIGHUP or when the file changes (validated, then components restart with the new config; a file save that changes no setting restarts nothing). `lmd-ng config get/set` read and write settings by their dotted names (`internal/config/edit.go`): `set` edits the YAML in place, validates the whole result first, and writes atomically; it asks for a password kept as a PBKDF2 hash in `.lmd-ng-config` beside `config.yaml`, typed at a terminal only; changing `quarantine.encryption_key` is refused while encrypted files sit in quarantine, unless `--force` |
| **Log** | `log/slog` + lumberjack rotation, dual stdout+file output |
| **Allowlist** | `allowlist.json`: files by content hash, signature globs, ransomware-check paths; managed with `lmd-ng allow`. On a remote-client host it stays on the client and DBS applies server list ∪ client list |
| **Hook scan** | `cmd/lmd-ng/hook_scan.go`: `lmd-ng hook-scan` checks one uploaded file through DBS for a web server (ModSecurity `@inspectFile`: one line, `1 OK` or `0 <signature>`, exit 0; generic mode: a line per file, exit 0, 1 or 2 as in maldet). It runs as the web server user with a client-only config and its own client certificate (over `server.socket_group` and `remote_address: unix:<path>`, or loopback TCP with `network: both`), changes nothing and sends no alert; an error lets the file through unless `--fail-closed`. See `docs/HOOKSCAN.md` |
| **Status / Doctor** | `internal/status`: plain-language health report and active checks, text/JSON; a paused RTP counts as protection down |
| **Throttle / Trust** | `internal/throttle` holds background scans on high load; `pkg/trust` recognises unchanged dpkg/rpm/pacman package files |
| **Util** | Helpers (size parsing, symlink resolution, safe open, checksums, path globs, atomic writes) |

## Signature Types

Scan runs in two passes. Pass 1 (hash-based, deterministic) runs all engines' `Scan()`. Pass 2 (heuristic, FP-prone) runs `ScanHeuristics()` on engines implementing `HeuristicScanner`, gated by `enabled_heuristics` config.

| Signature Type | Engine | Source | Pass | Gated By |
|---|---|---|---|---|
| `MD5` | LMDSignatureScanner | LMD native `dat/md5*.dat` | 1 (Scan) | — |
| `SHA256` | LMDSignatureScanner | LMD native `dat/sha256*.dat` | 1 (Scan) | — |
| `RFXN-MD5/SHA1/SHA256` | LMDSignatureScanner | RFXN `sigs/rfxn/` via `pkg/clamav` HDB | 1 (Scan) | — |
| `RFXN-MDB` | LMDSignatureScanner | RFXN `sigs/rfxn/` via `pkg/clamav` MDB | 1 (Scan) | — |
| `ClamAV-MD5/SHA1/SHA256` | ClamAVSignatureEngine | ClamAV CVD via `pkg/clamav` HDB | 1 (Scan) | `clamav_enabled` |
| `ClamAV-MDB` | ClamAVSignatureEngine | ClamAV CVD via `pkg/clamav` MDB | 1 (Scan) | `clamav_enabled` |
| `HEX` | LMDSignatureScanner | LMD native `dat/hex*.dat` | 2 (ScanHeuristics) | `enabled_heuristics: ["hex"]` |
| `YARA` | LMDSignatureScanner | `sigs/rfxn/rfxn.yara`, `sigs/custom.yara`, `sigs/custom.yara.d/*.yar\|*.yara` via `pkg/yara` (pure Go: the language plus the `math`, `hash`, `string`, `time`, `console`, `pe` and `elf` modules) | 2 (ScanHeuristics) | `enabled_heuristics: ["yara"]` |
| `WEBSHELL` | LMDSignatureScanner | `pkg/webshell`: obfuscation score of PHP, JSP, ASP, Perl and Python files | 2 (ScanHeuristics) | `enabled_heuristics: ["webshell"]` |
| `RFXN-NDB` | LMDSignatureScanner | RFXN `sigs/rfxn/` via `pkg/clamav` NDB | 2 (ScanHeuristics) | `enabled_heuristics: ["ndb"]` |
| `ClamAV-NDB` | ClamAVSignatureEngine | ClamAV CVD via `pkg/clamav` NDB | 2 (ScanHeuristics) | `clamav_enabled` + `enabled_heuristics: ["ndb"]` |

## CLI

```
lmd-ng [--config <path>]
  daemon                  # Start DBS + RTP in single process
    dbs [--log-file P]    # Start only DBS server (own log)
    rtp [--log-file P]    # Start only RTP client (own log)
  scan <path> [--log-file P]  # On-demand scan (DBS-first; local fallback unless server.remote_address is set)
  update                  # Manual signature update
  upgrade [--force]       # Self-upgrade binary from GitHub releases
  status [--json|--verbose|--check]  # Plain-language health report with fixes (--check exit: 0 ok, 1 look, 2 down, 3 could not run)
  doctor [--test-notify]  # status plus active checks (folders, certs, disk, test scan, test alert)
  desktop [enable|disable] [--socket P]  # Per-user popup agent: shows alerts from the daemon in your desktop session; enable/disable autostart at login
  allow file|signature|burst <x> | list | remove <id>  # Leave a file/signature/path alone
  rtp pause [--for D] | resume  # Hold real-time scanning for a while (--for 30m) or until resume; a restart of RTP ends a pause
  hook-scan [--mode modsec|generic] [--timeout D] [--fail-closed] [--list F|--stdin] <file>  # Web server upload hook (ModSecurity @inspectFile), maldet hookscan.sh replacement; no quarantine, no alert, not gated
  service
    install [dbs|rtp] [--log-file P]  # Install as OS service
    uninstall [dbs|rtp]   # Remove OS service
    start/restart [dbs|rtp]
    stop [dbs|rtp]
  quarantine
    list                  # List quarantined files
    add <file>            # Manually quarantine
    restore <id|path> [--to P] [--force] [--allow]  # Restore to original path, or export to custom path (--to) keeping evidence; refuses to overwrite without --force
    remove <id|path>      # Permanently delete (requires --force)
  cert issue <name> [--out DIR] [--force]  # On the DBS host: ca.crt + client.crt + client.key for one remote client
  cert list | revoke <name|serial|file>    # Show issued client certificates / refuse one from now on (no restart)
  config get <setting>    # Show a setting, or all settings of a group (secrets masked; no password)
  config set <setting> [value...] [--force]  # Change a setting in config.yaml (asks for the config password; running services reload by themselves; --force changes quarantine.encryption_key although quarantined files are locked with the current one)
  config set-password | reset-password  # Set the config password (typed twice at a terminal) / change it (asks the old one first)
  version
```

Commands that weaken or change protection (`rtp pause|resume`, `service install|uninstall|start|stop|restart`, `allow file|signature|burst|remove`, `quarantine restore`, `quarantine remove --force`, `upgrade`) need administrator rights and, once a config password is set, that password typed at a terminal (`cmd/lmd-ng/gate.go`: `adminGate`). `rtp pause` leaves `<base_path>/run/rtp.pause.json` for the running RTP, which holds a trusted request for its own PID, stops scanning, reports `paused` in its state file and `status`, and drops any leftover request when it starts.

Every command except `daemon`, `desktop` and `hook-scan` prints a report in the layout of `status` (`cmd/lmd-ng/report.go`: `runReport`, spinner on stderr, `--json`/`--verbose`/`--no-color`); their log lines go to the log file only. A mistyped command, a bad flag or a failed start is shown the same way, as a one-item report titled `LMD-NG` (`cmd/lmd-ng/failure.go`).

Each daemon component has its own log file: `daemon dbs/rtp --log-file` (default `<logs_dir>/lmd-ng-<component>.log`). `scan` defaults to the config `logging.filepath` and only writes a separate file with `--log-file`. `service install` bakes the config path, the component's log file, and the internal `--service` flag into the service definition. When run as a service, startup verifies the installed dependencies (an installed DBS service must be running before RTP) and fails otherwise.

---

## Critical Constraints

### Build — CGO + Zig
- `CGO_ENABLED=1` always. C/C++ via `hack/zcc.sh` only — never raw `gcc`/`clang`.

### Native Implementation (No os/exec in core)
- File traversal: `filepath.WalkDir`, not `find`.
- File monitoring: `fsnotify` (Linux/Windows), `fsnotify/fsevents` (macOS FSE via CGO).
- Signature matching: `crypto` for MD5/SHA256 hashes; `internal/scanner/hex.go` for LMD native HEX patterns; `pkg/clamav` for RFXN/ClamAV HDB, MDB, and NDB signatures, `pkg/yara` for YARA rules (pure Go, no libyara; a rule using `dotnet`, `magic`, `cuckoo` or something else it cannot run is skipped and counted), and `pkg/bytepattern` for the hex matcher NDB and YARA share.

### ClamAV
- Fully implemented: `ClamAVSignatureEngine`, pure-Go CVD/CLD/HDB/MDB/NDB parsers in `pkg/clamav/`. A `.cvd` is loaded only when its payload matches the header MD5 and ClamAV's RSA signature of that MD5 (`pkg/clamav/digital_signature.go`).
- Toggled via `clamav_enabled: false` in config. Off by default — enable when needed.
- ClamAV NDB body-pattern matching is additionally gated by `enabled_heuristics: ["ndb"]` — even with `clamav_enabled: true`, NDB requires explicit heuristic enablement.

### Configuration
- YAML via `spf13/viper`. Legacy `conf.maldet` vars → `config.yaml`. Search: `--config` flag → binary dir → `/etc/lmd-ng/` → `/usr/local/etc/lmd-ng/` → `/usr/local/lmd-ng/`.

### CLI & Scheduler
- `spf13/cobra` CLI, `robfig/cron/v3` scheduler. No OS cron.

### Cross-Platform
- `filepath.Join()` everywhere. No hardcoded paths.
- Service: `kardianos/service` (systemd/launchd/SCM).

### Logging
- `log/slog` only. No `fmt.Println` or `log.Fatal` in core packages.
- `lumberjack` for rotation. Rotation params bound to config.
- Per-component log files: `InitLoggerWithPath` splits DBS/RTP/scan logs; every logger shares the same rotation config (`max_size`, `max_backups`, `max_age`, `compress`) from `config.yaml`, only the filename differs.

### Context & Concurrency
- `context.Context` as first param for long-running functions. Scan methods check `ctx.Done()` intra-pass (hash computation, PE section parsing, heuristic scanning).
- Graceful shutdown via OS signals + context cancellation.
- `sync.Mutex`/`sync.RWMutex` on all shared state.
- `errgroup` / `sync.WaitGroup` — no goroutine leaks.

### Permission Resiliency
- Expect `os.ErrPermission` during walks. Log at Warn/Debug, never crash or abort scan.

### Streaming I/O
- Never `os.ReadFile` on target files. Use `os.Open` + `io.Reader` / `bufio.Scanner` for chunked processing. Keep memory minimal during walks.

### Error Handling
- Wrap with `fmt.Errorf %w`. Custom sentinel errors. Never suppress silently.

### No Stubbing
- Every function must be complete and production-ready. No `// TODO`, `// rest of code`, or placeholder logic.

### Dependencies
- Stdlib first. Third-party deps must be justified, widely adopted, CGO-free. Archive formats beyond the stdlib (xz, 7z, rar) use the pure-Go `ulikunitz/xz`, `bodgit/sevenzip` (with its codec libraries) and `nwaples/rardecode/v2`. rpm package trust reads the rpm database (SQLite, Berkeley DB or NDB) with `knqyf263/go-rpmdb` and the pure-Go SQLite driver `glebarez/go-sqlite`, linked on Linux only. Desktop popups use `godbus/dbus/v5` (Linux only) and `Microsoft/go-winio` (Windows named pipe, Windows only); macOS uses `/usr/bin/osascript` in the user agent, the only `os/exec` outside the Windows upgrader. `golang.org/x/term` reads the config password from a terminal without echo.

### Build Artifacts
- Output to `dist/` via Makefile. Integration tests validate compiled binary.

### Checks
- After a change run `make check`, or the one target that fits: `fmt-check`, `vet`, `vet-cross` (windows, and darwin without the packages that need cgo for fsevents), `lint` (staticcheck), `test-race`, `test-386` (catches `int` overflow in the 32-bit release builds), `vuln` (govulncheck; it reports the standard library until the local Go matches the Dockerfile's).
- Tests use the zig compiler from `hack/zcc.sh`, never raw `gcc`.
- Coverage floors, shown by `make test`: each `pkg/` package 85%, `internal/monitor`, `scanner`, `quarantine`, `rtp` and `updater` 80%, `cmd/lmd-ng` 60%. Do not lower them without a reason. A new test checks behaviour (files, report output, wire bytes), not that a mock was called.
- Go's build cache ignores `ZIG_TARGET_LIBC`. Build a local musl binary with its own `GOCACHE`, or `make test` fails to link with "relocation target ... not defined" (fix: `go test -a`).

---

## Non-Negotiable Rules

1. **No stubs.** Every file complete, production-ready.
2. **No guessing** on legacy bash logic, regex, or ambiguous architecture. Pause, state ambiguity, ask.
3. **Checks run freely, pipelines do not.**
   - Run without asking: `make fmt`, `fmt-check`, `vet`, `vet-cross`, `lint`, `test`, `test-race`, `test-386`, `vuln`, `check`; the same tools directly (`gofmt`, `go vet`, `go test`, `staticcheck`, `govulncheck`); `go build ./...`, `go mod tidy -diff`, `go mod verify`.
   - Ask first, giving the exact command and expected output: `make deps`, `tidy`, `build`, `release`, `publish`, `run`, `clean*`, `commit`, `rebase`, `push`; `go get`; goreleaser; docker; git commit or push; starting the daemon or a service. These change files, the network state or the system.
4. **No system temp dirs.** Runtime files in configured paths only.
5. **Minimal comments.** Comments describe WHY, never WHAT or HOW.
   - No step-by-step process descriptions, algorithm blueprints, or protection-mechanism detail.
   - No inline comments restating code (`// increment counter` on `counter++`).
   - No section separator comments (`// --- Section ---`).
   - Go doc comments on exported symbols: one line for simple functions, max three for complex ones.
   - If a comment would help a malware author bypass a detection mechanism, delete it.
   - No `ponytail:` (or similar) marker prefixes in comments. A limit or upgrade-path note is written as a plain comment.
6. **File names are full words.** No truncations (`object.go`, not `obj.go`; `value.go`, not `val.go`). A name of two or more words is `snake_case` (`seven_zip.go`, `hook_scan.go`).
   - Acronyms and names that are the real name of a format, protocol or tool stay as they are: `pe`, `elf`, `ndb`, `hdb`, `mdb`, `tls`, `http`, `io`, `rpm`, `dpkg`, `sed`, `fifo`, `rar`, `zip`, `yara`, `fsnotify`, `rtp`, `dbs`.
   - Fixed Go names stay: `doc.go`, `main.go`, `example_test.go`.
   - A test file is `<source_file>_test.go` next to the file it tests. A test that spans several files is named for its topic (`regression_test.go`).
   - Platform suffixes (`_linux`, `_darwin`, `_windows`, `_unix`, `_other`) stay as the last part of the name; never end another name in a GOOS or GOARCH word.
   - Package and directory names stay one lower-case word, since Go forbids underscores there.

---

## Directory Tree

File names follow rule 6 above.

```
lmd-ng/
├── cmd/lmd-ng/           # Entry: cobra CLI (main, daemon, scan, hook-scan, update, upgrade, status, doctor, allow, cert, config, service, rtp, quarantine, version)
├── internal/
│   ├── config/           # Viper YAML config, path resolution, reload on SIGHUP or file change, config get/set editing and password
│   ├── dbs/              # Database Signature Server (TCP/TLS, Unix socket, persistent pooled connections, client)
│   ├── rtp/              # Real-Time Protector (FS monitor client)
│   ├── scanner/          # Signature engines, pipeline, walker, scan coordinator
│   ├── allowlist/        # Operator allowlist (files, signatures, paths)
│   ├── status/           # status and doctor reports
│   ├── throttle/         # Hold background scans while the machine is busy
│   ├── monitor/          # Platform-specific FS events (linux inotify / darwin FSEvents / fsnotify), coalescer, burst check
│   ├── scheduler/        # Cron-based update + scan scheduling
│   ├── updater/          # LMD + ClamAV signature download
│   ├── upgrade/          # Binary self-upgrade (GitHub Releases API, platform-specific swap)
│   ├── quarantine/       # Streamed AES-256-GCM quarantine, metadata capture, Clean (disinfect in place)
│   ├── protocol/         # Binary wire protocol + TLS
│   ├── notifier/         # Email, Telegram, Discord, and Slack notifications
│   ├── desktop/          # Desktop popups: alert socket feed (daemon side), per-user agent, autostart (D-Bus / osascript / MessageBox)
│   ├── service/          # OS service management (kardianos/service)
│   ├── log/              # slog wrapper + lumberjack rotation
│   └── util/             # Helpers (size parsing, symlink resolution, safe open, checksums)
├── pkg/                  # Public packages: no import of internal/, documented API, usable by other programs
│   ├── bytepattern/      # Hex signature matcher (wildcards, gaps, alternates, ~XX): NDB and YARA share it
│   ├── clamav/           # ClamAV database parser and matcher (CVD/CLD/HDB/MDB/NDB)
│   ├── yara/             # YARA rules in pure Go (language, math, hash, string, time, console, pe, elf)
│   ├── archive/          # Bounded walking of zip, tar, gz, bz2, xz, 7z and rar archives
│   ├── disinfect/        # maldet cleaner rules: sed subset applied natively
│   ├── trust/            # dpkg/rpm/pacman package file index
│   └── webshell/         # Web-shell score of PHP, JSP, ASP, Perl and Python scripts
├── docs/
│   ├── ARCHITECTURE.md   # Module map, component internals, data flows
│   └── WORKFLOWS.md      # Pipeline flow diagrams, operational sequences
├── hack/zcc.sh           # Zig C compiler wrapper
├── hack/zcxx.sh          # Symlink to zcc.sh (C++ wrapper)
├── dist/                 # Build output (generated, not in repo)
├── config.yaml.example   # Full annotated config template
├── Makefile              # Build and check targets (deps, build, release, docker-build, fmt, vet, lint, test, check, clean)
├── .goreleaser.yml       # Cross-platform release config
├── Dockerfile            # Multi-stage Go+Zig build, distroless final image
├── AGENTS.md             # Agent instructions (also via symlinks CLAUDE.md, GEMINI.md)
├── README.md             # Project readme
├── LICENSE               # License file
├── go.mod                # Go module definition
├── go.sum                # Dependency checksums
├── .gitignore            # Git ignore rules
└── .dockerignore         # Docker ignore (symlink → .gitignore)
```

---

## References

| File | Purpose |
|---|---|
| `config.yaml.example` | Full annotated config reference |
| `docs/ARCHITECTURE.md` | Module map, component internals, data flows |
| `docs/WORKFLOWS.md` | Pipeline flow diagrams, operational sequences |
| `TASKS.md` | Current project state — read before every session |
| `Makefile` | Build targets and cross-compilation |
| `.goreleaser.yml` | Release configuration (darwin/linux/windows × 386/amd64/arm64) |
| `hack/zcc.sh` | Zig CC wrapper — source of truth for build flags + security hardening |
| `internal/scanner/` | Core scanning logic — walker, signature engines, coordinator |
| `internal/dbs/` | DBS server implementation |
| `internal/rtp/` | RTP client implementation |
| `pkg/clamav/` | ClamAV database parser (CVD/CLD/HDB/MDB/NDB) |
| `pkg/yara/` | Pure-Go YARA engine and modules |
| `pkg/bytepattern/` | Hex signature matcher shared by NDB and YARA |
