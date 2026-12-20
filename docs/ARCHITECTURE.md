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
        Status["status.go, doctor.go, allow.go"]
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
        Allowlist["allowlist/"]
        StatusPkg["status/"]
        Throttle["throttle/"]
        Util["util/"]
    end

    subgraph pkg["pkg/ (public, no import of internal/)"]
        ClamAV["clamav/"]
        Yara["yara/"]
        BytePattern["bytepattern/"]
        Archive["archive/"]
        Disinfect["disinfect/"]
        Trust["trust/"]
        Webshell["webshell/"]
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
    Status --> StatusPkg
    StatusPkg --> DBS
    StatusPkg --> RTP
    Scanner --> Allowlist
    Scanner --> Trust
    Scanner --> Yara
    Scanner --> Archive
    Scanner --> Webshell
    ClamAV --> BytePattern
    Yara --> BytePattern
    Monitor --> Throttle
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
    RTP->>RTP: coalesce until the file settles (settle_time)
    RTP->>RTP: walker.ApplyFilters
    RTP->>DBS: ScanFile (path scan on a unix socket, else stream chunks)
    DBS->>DBS: Pipeline.Scan
    DBS->>RTP: ScanResult (matched=true)
    RTP->>Q: quarantine.Quarantine
    RTP->>RTP: notifier.SendDetection
```

| Component | Package | Role |
|---|---|---|
| **DBS** | `internal/dbs/` | Signature server — holds engines, accepts scan requests, returns results |
| **RTP** | `internal/rtp/` | FS monitor — watches paths, streams changes to DBS, handles quarantine locally; publishes `run/rtp.state.json` and honours a trusted `run/rtp.pause.json` request (`lmd-ng rtp pause`) |
| **Scanner** | `internal/scanner/` | Engine interface + LMD/ClamAV scanners + walker + coordinator |
| **Monitor** | `internal/monitor/` | Platform-specific FS events (inotify Linux, FSEvents macOS, fsnotify Windows), event coalescer, load throttle, burst (ransomware-like activity) alert |
| **Protocol** | `internal/protocol/` | Binary wire format over TLS (unix socket or TCP) |
| **Quarantine** | `internal/quarantine/` | Chunked AES-256-GCM encrypt, POSIX metadata capture, short-ID lookup |
| **Updater** | `internal/updater/` | Download LMD/ClamAV signatures and the cleaner rule pack, version check, atomic install |
| **Disinfect** | `pkg/disinfect/` | Read maldet cleaner rules as data; apply their `sed` expressions natively |
| **Hook scan** | `cmd/lmd-ng/hook_scan.go` | Web server upload hook: checks one file through DBS and prints the verdict ModSecurity reads (or a line per file with exit codes 0, 1, 2); see [HOOKSCAN.md](HOOKSCAN.md) |
| **Upgrade** | `internal/upgrade/` | Binary self-upgrade — GitHub Releases API, zip extraction, platform-specific swap |
| **Scheduler** | `internal/scheduler/` | Cron-based update + scan scheduling |
| **Notifier** | `internal/notifier/` | Email (SMTP), Telegram (Bot API), Discord (webhook), Slack (incoming webhook), desktop popups (local feed) on quarantine events |
| **Service** | `internal/service/` | OS service install via `kardianos/service`; `CheckPrivilege` is also the administrator check of the CLI gate (`cmd/lmd-ng/gate.go`) |
| **Config** | `internal/config/` | YAML via Viper, path resolution, reload on SIGHUP or file change, `config get/set` editing |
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
| 0x0C | `MsgScanPathRequest` | client→server | Absolute path; the server opens the file itself. Unix socket only, answered with `MsgScanResult` or a `MsgError` that makes the client stream instead |
| 0x0D | `MsgReloadAllowlist` | client→server | Empty; re-reads `allowlist.json`, answered with `MsgReloadAck` |
| 0x0E | `MsgClientAllowlist` | client→server | JSON `allowlist.Wire` (file hashes + signature globs), validated by `allowlist.DecodeWire`. The server applies it, together with its own list, to every later scan on that connection; answered with `MsgReloadAck`, or a `MsgError` that leaves the connection open. The last piece of a list that was sent in several |
| 0x0F | `MsgClientAllowlistPart` | client→server | A leading piece (up to one frame) of an allowlist bigger than one frame, answered with `MsgReloadAck` or a `MsgError` starting `allowlist busy` when the server will not hold more |
| 0x10 | `MsgClientAllowlistDigest` | client→server | The 32-byte SHA-256 of the encoded allowlist. Answered with `MsgReloadAck` when the server already holds that list (it applies it to the connection), or a `MsgError` starting `allowlist not held`, after which the client sends the list |

**Limits:** `MaxChunkSize` = 32KB, `MaxPayloadSize` = 1MB. TLS mandatory (`tls.VersionTLS13`, mutual auth). Auto-generated certs use ECDSA P-256.

**Note:** `MsgReloadSignatures`/`MsgReloadAck` are used by `lmd-ng update` to notify a running DBS server to reload engines after signature download. `MsgReloadSignatures` and `MsgReloadAllowlist` are refused (`MsgError`) unless the peer is trusted (`Server.trusted`): a unix socket peer whose uid is root or the server's own (`util.PeerUID`, the kernel's credentials), or a loopback TCP peer that presents this host's own client certificate. A scanning client does not maintain the server, whether it is another machine, a hook, or a user let in by `server.socket_group`. `MsgScanPathRequest` has the same condition, because the server opens the file with its own rights.

### Remote database server

`server.remote_address` ("host:port", or "unix:<path>" for a server on this same machine) turns a host into a client-only one. `ServerConfig.DialEndpoint()` makes every client (RTP, `scan`, `status`, `allow`) dial it; a client-only host never asks for path scans. Without it, clients dial the local endpoint, with a listen-everywhere host (`0.0.0.0`, `::`) mapped to loopback.

- **Trust:** mutual TLS is unchanged. The server accepts only client certificates signed by its CA. `lmd-ng cert issue <name>` (`protocol.IssueClientCert`) writes `ca.crt`, `client.crt` and `client.key` for one client; the client keeps them in its `certs_dir`. `EnsureCerts` never generates anything on a remote host, so it cannot create a second CA. `IssueClientCert` also records each certificate (name, serial, dates) in `<certs_dir>/clients.json`. `lmd-ng cert list` shows them and `cert revoke <name|serial|file>` marks one revoked; `protocol.Revocations` re-reads the file at most once a second, the TLS handshake refuses a revoked serial (`VerifyConnection`), and `handleConnection` checks again before each request, so a pooled connection stops too. A damaged list keeps the previous one in force. This host's own certificates cannot be revoked.
- **Listening:** `server.network` is `unix`, `tcp` or `both`; `both` opens the unix socket (for this host: RTP, `scan`, `update`, with path scans) and the TCP address (for hooks and remote clients) behind one TLS configuration (`dbs.newListeners`, one accept loop each). `server.socket_group` makes the unix socket `0660` for that group, so a web server user can reach it; that user is not trusted, so it can have files scanned and nothing else.
- **No local signatures:** the remote host downloads none, `scan` does not fall back to local engines (an unreachable server is a failure with a fix), and `update` fetches only the cleaner rule pack. `status` reads the server's signature age and ClamAV versions from `StatusData` (`last_update_unix`, `cvd_database_versions`).
- **Allowlist:** `allowlist.json` stays on the client. `dbs.Client` sends it as `MsgClientAllowlist` after each dial, re-checks the file on every use and replaces pooled connections whose copy is old, so an entry from `allow file` counts for the very next scan. The pipeline checks `server list ∪ client list` (`allowlist.Union`, via `scanner.WithClientAllowlist`), so an allowed signature name still lets a later pass run, exactly as locally. A verdict reached with a client list is never cached for other clients. A server too old to know the message is detected once and the client goes on without it, with a warning. A client first offers the list's digest (`MsgClientAllowlistDigest`); the list itself is sent only when the server does not hold it, so a pool of connections uploads it once. A list over one 1 MB frame goes in `MsgClientAllowlistPart` pieces and ends with `MsgClientAllowlist` (up to `allowlist.WireMax`, 16 MB, and 100,000 entries). The server holds unfinished pieces under a 64 MB budget across connections (a list that fits one frame is not counted, and any other message drops pieces that are waiting) and shares decoded lists between connections that send the same one (`matcherCache`). A server out of budget answers `allowlist busy`: the client tries again up to three times, then scans on that connection without its list and does not pool it. A server that does not know the digest message closes the connection; the client notes that and sends whole lists from then on.
- **Services:** `service.DependenciesFor(comp, remote)` drops the DBS dependency of RTP, `daemon` runs RTP only, `service install dbs` is refused, and `service` commands without a component act on RTP only.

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

### Pipeline (`pipeline.go`)

Policy around the engines, built once from config and shared by DBS and the local scanner:

1. **Allowlist:** a file whose SHA-256 and size are allowed returns clean (this also applies to files inside archives). Allowed signature names are never reported.
2. **Hash pass:** every engine's `Scan()`. Digests are computed once for all engines and only for the algorithms some loaded store can match.
3. **Archive pass** (`pkg/archive`): if the file is an archive (recognised by magic bytes), each file inside is scanned with the same hash and heuristic passes. A hash match returns at once; a pattern match is kept while the walk continues, and returned only if nothing stronger turns up. The result names the archive; the inner path travels in `DetectionID` as `archive:<path> :: <id>`. An archive up to 1 MiB also gets the pattern pass on its own bytes (a script with a small archive glued on must not hide); bigger archives are only opened, since their packed bytes would cost CPU for nothing. An allowlisted file skips every pass.
4. **Heuristic pass:** `ScanHeuristics()`, for paths in `heuristic_exclude_paths` (Wine/Proton/Steam prefixes anchored to home directories, so an upload folder named `.wine` cannot hide a web shell) the HEX and NDB patterns are skipped, while YARA and web-shell scoring still run on scripts (by extension, `#!` or `<?php` in the first bytes), ignoring `ignore_signatures` (`PUA.*` by default), and dropping a match on a file that still equals its dpkg, rpm or pacman package record.

Tiers: `MD5`, `SHA256`, `*-MD5/SHA1/SHA256`, `*-MDB` are **hash** tier (exact); `HEX` and `*-NDB` are **heuristic** tier. `scanner.Respond` quarantines on hash tier, and on heuristic tier only when `heuristic_action: quarantine`.

### Archives (`pkg/archive`)

zip, tar, gzip, bzip2 (stdlib), xz (`ulikunitz/xz`), 7z (`bodgit/sevenzip`), rar (`nwaples/rardecode`), all pure Go. Entry names are only reported, never used as paths on disk. Encrypted entries (zip flag/AES, 7z, rar, including encrypted headers) are skipped and counted. Limits (`scanner.archive.*`): depth, entries, per-file and total size, unpacked-to-packed ratio, time. Reaching one stops that archive and counts it as partly scanned; it is not a detection. Entries up to `server.stream_buffer_limit` stay in memory, larger ones spill to `<base_path>/tmp`. `SizeGate` lets archives exceed `max_filesize` up to `archive.max_archive_size`.

### Scan result cache (`cache.go`)

DBS remembers files that scanned clean, keyed by device, inode, size, mtime and ctime (ctime cannot be set back), and tied to a generation that changes on every signature or allowlist reload. Detections are never cached.

### LMDSignatureScanner

Dispatched in two passes by `Pipeline.Scan`:

**Pass 1 — `Scan()` (deterministic, hash-only):**
MD5 → SHA256 → RFXN HDB (MD5/SHA1/SHA256 file-hash lookup) → RFXN MDB (PE section hash). Short-circuits on first match. SHA1 computed alongside MD5+SHA256 in single `io.MultiWriter` pass.

**Pass 2 — `ScanHeuristics()` (pattern-based, gated by `enabled_heuristics`):**
HEX → RFXN NDB → YARA → web-shell score. Only runs if no hash match was found in Pass 1. Short-circuits on first match.

| Sub-scanner | Source | Matching | Pass |
|---|---|---|---|
| **MD5** | `signatures/dat/md5*.dat` + `custom.md5` | `map[string]string` hash→name lookup | 1 (Scan) |
| **SHA256** | `signatures/dat/sha256*.dat` + `custom.sha256` | `map[string]string` hash→name lookup | 1 (Scan) |
| **RFXN HDB** | `signatures/rfxn/` via `pkg/clamav` | File-size-gated MD5/SHA1/SHA256 hash lookup | 1 (Scan) |
| **RFXN MDB** | `signatures/rfxn/` via `pkg/clamav` | PE section hash lookup (PE files only) | 1 (Scan) |
| **HEX** | `signatures/dat/hex*.dat` + `custom.hex` | `bytes.Contains` + wildcard matching (depth 256KB) | 2 (ScanHeuristics) |
| **RFXN NDB** | `signatures/rfxn/` via `pkg/clamav` | Body hex patterns (depth 256KB) | 2 (ScanHeuristics) |
| **YARA** | `signatures/rfxn/rfxn.yara`, `custom.yara`, `custom.yara.d/` via `pkg/yara` | Atom index plus verification (depth `yara_depth`, 1 MiB) | 2 (ScanHeuristics) |
| **Web-shell score** | `pkg/webshell` | Weighted signals, threshold 10 (depth 256KB) | 2 (ScanHeuristics) |

**Guards:**
- `HashAllowlistPaths`: files under these prefixes skip hash detection (protects `/usr/bin/*`)
- PE detection (`clamav.DetectFileType`) decides whether to hash PE sections for MDB lookups. HEX signatures apply to every file type.
- Hash engines share one MD5/SHA1/SHA256 pass per file (`sharedDigests`), so enabling ClamAV does not hash the file twice.
- HEX and NDB heuristic sub-scanners gated by `enabled_heuristics` config. Default: `["hex", "yara", "webshell"]`. Add `"ndb"` to enable NDB body-pattern matching (accepts FP risk).
- **YARA** (`pkg/yara`) is a pure-Go matcher. It reads the YARA language and the `math`, `hash`, `string`, `time`, `console`, `pe` and `elf` modules; there is no libyara and no CGO.
  - **Strings:** text with `ascii`, `wide`, `nocase`, `fullword`, `xor`, `xor(lo-hi)`, `base64` and `base64wide` (also with an alphabet); hex with wildcards, nibbles, `~XX`, jumps and alternation (a jump inside an alternation is spelled out as alternatives, at most 8); regex over bytes (a dot or a negated class is one byte, `\xNN` is one byte, `{,m}` works, `wide` matches UTF-16 text; a match is looked for at every place one could start, so matches overlap as in libyara (`/a+/` on `aaa` counts three), except for a pattern that looks at the edges of the text; `nocase` with a byte above 0x7F is skipped).
  - **Conditions:** integer, float and string values with static types; `and`/`or`/`not`/`defined` with YARA's undefined logic (undefined counts as false in `and`/`or`, stays undefined under `not`); the comparison, bitwise and arithmetic operators at YARA's precedence; `contains`, `icontains`, `startswith`, `istartswith`, `endswith`, `iendswith`, `iequals`, `matches`; `filesize`, `uintN`/`intN`; `$a`, `$a at`, `$a in`, `#a`, `#a in`, `@a[n]`, `!a[n]`; `N of`, `N% of`, `all|any|none of` over strings (with `at` and `in`) or over earlier rules (`any of (r*)`); `for ... in (lo..hi | a, b)`, `for ... in module.array`, `for k, v in module.dict` and `for ... of` with the anonymous `$`, `#`, `@`, `!` (loops at most 4 deep, bounded work per rule and file); `global` and `private` rules (a global rule gates only its own file); `include` of files inside the signatures folder (16 deep, cycles refused); the externals `filename`, `filepath` (the full path) and `extension` (lower case).
  - **Modules:** read each file lazily and once; a PE or ELF is parsed with bounds on every count, offset and walk, and what is not a PE or ELF is undefined. The tables are read from the file itself, so a rule can look past `yara_depth`; a file that was cut off with no file to read the rest from makes the module's values unknown, never absent. `pe` follows libyara 4.5: the headers, sections (with `full_name`), imports and delay imports (`imports()` with the `IMPORT_*` flags, `import_details`, `delayed_import_details`, `import_rva()`), exports, resources, `version_info`, the Rich header (`rich_signature.version()` and `toolid()` count uses), the debug path (PDB 2.0, 7.0 and Mach-O records), the overlay, `imphash()` (ordinals named from libyara's tables), `calculate_checksum()`, and the Authenticode signature (the signer certificate, the certificate set in `certificates[]`, `digest_alg`, `digest` and `valid_on()`; nothing is verified, so `is_signed` is undefined for a file that has one, and `verified`, `file_digest`, `countersignatures` and nested signatures are not offered); `elf` has the header, sections, segments, dynamic entries and symbols; a file whose section table `debug/elf` refuses (a bad name table index, a table past the end of the file) still shows its header fields, its segments and its dynamic entries, as in libyara, and a head cut off before the tables it names makes the module unknown. A module function that panics on a hostile file makes its answer unknown.
  - **Skipped and counted** at start: `dotnet`, `magic` and `cuckoo` (`module <name>`), `entrypoint`, the externals `filetype`, `md5` and `owner`, a field or function of `pe`/`elf` not listed above (`module field`, `module function`), mixed types (`type`), `telfhash` and `import_md5`, `nocase` with high bytes in a regex (`regex bytes`), a regex that uses a form YARA lacks (`regex`) or looks at the text edges while `wide` (`regex wide anchor`), hex forms with nested alternation, and rules too big to hold (`too many strings`). A hex string with a modifier, a regex with `xor`, and a hex string that starts or ends with a jump are refused as libyara refuses them (`syntax`).
  - **Matching:** each string gets a 3-byte atom chosen to be rare; one pass over the buffer finds atoms and verifies only those candidates (the byte matcher, `pkg/bytepattern`, is shared with NDB). A file cut off at `yara_depth` is evaluated with unknown-value logic, so `$a and not $b` cannot fire on a string that may sit in the unread part; after 1,000 matches of one string its count is a lower bound.
- **Web-shell score** (`pkg/webshell`, with `Score`, `Candidate` as the cheap precheck, and `TrustedZoneScript`) adds weak signals (decoder, code-execution call, request input; each +1), language combinations (request input inside `eval`/`exec`, a decoder chain inside `eval`, `defineClass` or `Assembly.Load` of a decoded blob; +3 to +10) and capped generic signals (long unbroken runs, high-entropy string blobs, dense escapes; at most +6 together). A file scores at 10 or more to be reported, so no single weak signal does it. A marker of ionCube, SourceGuardian or Zend Guard in the first 4 KiB only drops the generic signals; a decoder chain or request input in the same file still counts. Each pattern runs only after a cheap literal check, so a large tree stays affordable.
- NDB body signatures are matched on raw bytes by `pkg/bytepattern` (literal and masked bytes, `*` and `{n}` `{-n}` `{n-}` `{n-m}` gaps, `(aa|bbcc)` alternates). Go's `regexp` is not used: it works on UTF-8 runes, so it cannot match bytes >= 0x80 and rejects gaps above 1000. A step budget bounds the search, patterns need at least 4 static bytes, and offsets that need PE/ELF header parsing (`EP+n`, `Sx+n`) are rejected at load instead of matching anywhere. `EOF-n` offsets are only evaluated when the whole file was read.
- PE section hashing (MDB) is bounded: sections extending past end of file are skipped, total hashed bytes stay within the file size, and zero-filled sections are capped.

### ClamAVSignatureEngine

Dispatched in two passes by `Pipeline.Scan`:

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
3. Min/max file size check (max is the larger of `max_filesize` and `archive.max_archive_size`; the exact test happens once the file is open)
4. Owner filters (Unix: UID/GID via `syscall.Stat_t`; Windows: no-op)
5. Scan-ignore file patterns: glob match against `filepath.Base(path)` using `scan_ignore_file_patterns` config. Extension shorthand (`.log` → `*.log`) auto-normalized. Default list covers unopenable archives (arj, cab, iso), VM/disk images, logs, cache/temp, editor/system artifacts, LMD-NG internal artifacts, and office temp lock files. While archive scanning is on, zip/tar/gz/bz2/xz/7z/rar patterns are ignored here, because archives are recognised by content.
6. Skip orphan inodes (Nlink==0); a `#*` name in `/tmp` is scanned like any other, since malware can pick any name
7. Skip editor/tool lock files — `.#*` Emacs autosave and GnuPG agent lock files (silent)
8. Exclude regex check (if set)
9. Include regex check (if set)

Platform-specific: `walker_unix.go` (`ownerFilter` — user/group names resolved to UID/GID once at construction), `walker_windows.go` (no-op). `max_depth` follows `find -maxdepth`: entries directly in the scan root are depth 1.

---

## 4. Quarantine (`internal/quarantine/quarantine.go`)

### Flow

```mermaid
flowchart LR
    A["Capture metadata<br/>(os.Lstat)"] --> B["Generate ID<br/>(16 random bytes)"]
    B --> C{"encryption<br/>enabled?"}
    C -- Yes --> D["AES-256-GCM<br/>encrypt (64 KiB chunks)"]
    C -- No --> E["Move to<br/>quarantine dir"]
    D --> E
    E --> F["chmod 0o000<br/>(lock)"]
    F --> G["Write<br/>.metadata.json"]
```

### Cleaning (`Clean`, `pkg/disinfect/`)

With `quarantine.clean: true`, `scanner.Respond` first looks for a cleaner rule: each detection name loses its `{TYPE}` prefix and trailing `.N` (`{HEX}php.inject.n1zb.577` becomes `php.inject.n1zb`), and the folder `<signatures_dir>/clean/` is searched for that name and then `custom.<name>`. The rule files are maldet's bash scripts, but they are never executed: only the single-quoted `sed` expressions are read, and only `s/RE/TEXT/` (flag `g`), `/RE/d` and `/RE1/,/RE2/d` are understood. GNU basic regular expressions are rewritten to POSIX ERE and matched leftmost-longest like sed; a rule that needs anything else (`\<`, `\w`, a backreference, a `[\x41]` escape) is skipped, so it is never half applied, and `lmd-ng status` lists it. Only pattern-only detections are cleaned: a hash match is a known sample and is always quarantined. Archives are never cleaned.

`QuarantineManager.Clean` opens the file through its pinned folder, writes the rewritten content to a private staging file in the quarantine folder (it keeps the original's extension, since web-shell scoring picks the language by it), and asks the caller to scan that copy with every engine. Only if nothing matches does it keep an encrypted backup of the original (marked `cleaned` in the metadata), write the copy beside the file with its owner and mode, and rename it over the original, but only while the original is still the same inode with the same size and mtime. A file written to meanwhile, or any failure, rolls the backup back and leaves the file as it was; `Respond` then continues with the usual quarantine or alert. A cleaned file is a new file (new inode, mtime now), as with `sed -i`. Cleaning is skipped, and `status` warns, when `heuristic_exclude_paths` or `hash_allowlist_paths` cover the quarantine folder: the copy would be checked less strictly than the file.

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

- **Full restore** (default): read metadata → refuse if the original path's parent became a symlink or the target is a symlink or an existing file (`--force` allows replacing a regular file) → `chmod 0o400` to open → decrypt according to the metadata, not the current `enable_encryption` setting → write to an exclusively created temp file beside the target, applying ownership, mode and mtime on the open handle → rename into place → **delete** the quarantine file + sidecar.
- **Export** (`--to <path>`): same write path to a custom location for analysis, then a `.original-path.txt` sidecar recording the original path → **keep** the quarantine entry (evidence preserved). Used when the sample must be pulled out into a sandbox or analysis directory without losing where it came from.

The original path is stored with its directory symlink-resolved, so a later restore can tell a changed parent from the one that was quarantined.

**Path safety.** The daemon runs as root and the file names come from users, so a user could swap a folder for a symlink between the scan and the quarantine and make root act on another file. Quarantine, restore and export therefore resolve the path with `util.ResolveChecked`, which refuses a symlink owned by a non-root user that points at something that user does not own, then pin the folder with `os.Root` (`util.PinDir`, re-checked after opening) and open, rename and remove only through that handle. A swap after the pin cannot redirect anything. Exported samples are written 0600 with no ownership or setuid bits.

### Short-ID Lookup

Minimum 4 characters. Scans `*.quarantined` files, extracts hex ID after last `.` in basename. Returns unique match or errors on ambiguity.

---

## 5. Configuration (`internal/config/`)

### Config Sections

| Section | Purpose |
|---|---|
| `app` | `base_path` and the folders for signatures, clamav, quarantine and logs. Each folder has this one setting and is relative to `base_path` unless absolute, so setting `base_path` alone moves them all |
| `logging` | Level, output mode, file path, lumberjack rotation |
| `server` | Network (unix/tcp), socket path/address, backlog, connection pool, stream buffer limit, TLS |
| `quarantine` | Enabled, `clean` (disinfect files that have a cleaner rule), path, encryption toggle + key, `max_file_size` (default `100M`, keep it at or above `scanner.archive.max_archive_size`) |
| `monitor` | Watch paths, exclude dirs (auto-appended: sigs, clamav, quarantine, logs), `settle_time`, `max_wait`, `max_pending`, `workers`, `burst_detection` |
| `scanner` | ClamAV toggle + hex depth, file size/depth filters, max symlink depth, hex depth, CPU/concurrency limits (0 = automatic), `max_load`, `cache_size`, owner/regex filters, hash allowlist, scan-ignore patterns, enabled heuristics, `heuristic_action`, `heuristic_exclude_paths`, `ignore_signatures`, `trust_system_packages`, `archive` |
| `scheduler` | Update interval (cron), scan interval (cron) |
| `updater` | Auto-update, LMD URLs + checksum, cleaner rule pack URL, ClamAV mirror/databases, binary auto-upgrade, release API |
| `notification` | Email (SMTP), Telegram (Bot API), Discord (webhook), Slack (incoming webhook) |

Files larger than `quarantine.max_file_size` are refused with `ErrFileTooLarge` and are **not** quarantined. The limit is a policy, not a memory bound: encryption and decryption stream in 64 KiB chunks, so raising it costs disk space only. Entries written before streaming (single `Nonce` in the metadata) are decrypted in memory and still capped by it.

### Search Order

1. `--config <path>` flag (if provided)
2. Binary's directory (resolved via `os.Executable` + symlink resolution)
3. `/etc/lmd-ng/`
4. `/usr/local/etc/lmd-ng/`
5. `/usr/local/lmd-ng/`

### Reload (SIGHUP or file change)

On `SIGHUP`, or one second after the config file changes (`cmd/lmd-ng/config_watch.go` watches the file's folder with fsnotify, because an atomic save replaces the file), the daemon re-reads the YAML through the same `load()` used at startup (defaults → file → path resolution → validation). A config that fails to read or validate is rejected and the running component is left alone. A valid one replaces the active config, and the component (DBS, RTP, or both) is stopped and started again with it, so every setting takes effect. A file save that leaves every setting as it was (a `touch`, a comment edit) restarts nothing; SIGHUP always restarts. Windows has no SIGHUP; the file watch covers it, so no restart is needed. A symlinked config is watched at its target.

### Editing (`edit.go`, `password.go`)

`config get` lists settings from a table built by reflection over `Config` and its `yaml` tags; fields tagged `secret:"true"` are shown as `(hidden)`. `config set` parses the value by the field's type, edits the file as a YAML node tree (other keys and comments stay), loads the whole result through `load()` and writes it only if it is valid, atomically. Before that it asks for the configuration password: a salted PBKDF2-SHA256 record in `.lmd-ng-config` beside the config file, typed at a terminal (`golang.org/x/term`; piped input is refused). The password guards the command line only: whoever can write the config folder can still edit `config.yaml` or delete the record. `config set` writes through a symlinked config to its target, and matches keys in any letter case, as Viper does. Changing `quarantine.encryption_key` is refused while encrypted files are in quarantine (each file's key is wrapped with the master key derived from it) unless `--force` is given. A running daemon sees the change through the file watch above.

---

## 6. Notification (`internal/notifier/`)

Triggered on **every detection**: from the real-time monitor, scheduled scans and on-demand scans. Wording follows how far the match can be trusted and never shouts: *threat removed* (quarantined), *threat cleaned* (injected code removed, original kept in quarantine), *threat found* (hash match left in place) and *review suggested* (pattern match only: "may be a false alarm, nothing was changed", with the `lmd-ng allow` command). Every message ends with a next step. `Limiter` sends a finding that stays on disk once per 24 hours and folds more than 5 messages a minute into one summary. The same channels carry the "unusual document changes" notice from the burst check and `doctor --test-notify` messages.

| Provider | Implementation |
|---|---|
| **Email** | HTML email via SMTP. Subject: the notice title and host, for example `LMD-NG: Threat Removed (<hostname>)`. Two modes: direct TLS (port 465) or STARTTLS + `PlainAuth`. |
| **Telegram** | POST to `api.telegram.org/bot<token>/sendMessage`. HTML-formatted message with host, time, file path, signature name. |
| **Discord** | POST to webhook URL. Rich embed whose colour follows the tone (green, amber, red), structured fields, next step, footer, timestamp. |
| **Slack** | POST to incoming webhook URL. Block Kit layout with header, dividers, 2-column section fields, context footer. |
| **Desktop** | `internal/desktop`. The RTP daemon listens on `notification.desktop.socket_path` (a Unix socket, mode 0666; a named pipe with an ACL on Windows) and sends each alert as one JSON line. The peer uid is read with `SO_PEERCRED` (`LOCAL_PEERCRED` on macOS) and only root and `notification.desktop.users` stay connected. Each user runs `lmd-ng desktop` (autostart with `desktop enable`), which dials the socket, reconnects with a growing pause and shows alerts: `org.freedesktop.Notifications.Notify` on the session bus (Linux), `osascript` with the text as arguments (macOS), `MessageBox` (Windows). A slow agent loses alerts, never the daemon (16 queued per agent, 32 agents). The popups sit behind the same `Limiter` as the other channels. Only the running daemon feeds them: a one-off `lmd-ng scan` does not. |

`MultiNotifier` broadcasts to every enabled provider and aggregates their errors; each provider has its own timeout, so an unreachable one never blocks the others or daemon shutdown. Untrusted values (file paths, signature names) are escaped for each platform (HTML for Telegram, `& < >` for Slack, markdown for Discord), truncated to platform limits, and any URL is stripped from error text because webhook URLs and bot tokens are secrets.

---

## 7. Service (`internal/service/`)

### Components

| Service Name | Component | Description | Requires Running |
|---|---|---|---|
| `lmd-ng-dbs` | `dbs` | Database Signature Server | — |
| `lmd-ng-rtp` | `rtp` | Real-Time Protector | `dbs` |

### Startup Dependencies

When a component starts as an OS service (`daemon <comp> --service`), it verifies its required services are running before proceeding (`service.StatusService`). RTP requires DBS when the DBS service is installed on this host (`service.RequiredServices`; under systemd the unit uses `Wants=` + `After=`, so a removed or stopped DBS does not take RTP down). A stopped installed dependency aborts startup with an error. With `server.remote_address` set RTP has no local dependency (`DependenciesFor`). Combined `lmd-ng daemon` starts all components in-process, so dependencies are satisfied by construction and no inter-service check runs.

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
    F0 --> F{"OS?"}
    F -- Unix --> G["Atomic inode swap (rename),<br>old binary restored on failure"]
    F -- Windows --> H["Batch trampoline<br>(swap, then start services)"]
    G --> I["Start services<br>(DBS→RTP)"]
```

### Components

| Component | Location | Role |
|---|---|---|
| `Upgrader` | `internal/upgrade/upgrade.go` | GitHub API client, download, archive extraction |
| `copyFile` | `internal/upgrade/copy.go` | Shared cross-platform file copy (Unix fallback, Windows binary copy) |
| `ReplaceBinary` (Unix) | `internal/upgrade/upgrade_unix.go` | Atomic `os.Rename` with cross-device fallback; moves `.old` back if any step fails |
| `ReplaceBinary` (Windows) | `internal/upgrade/upgrade_windows.go` | Batch trampoline with absolute paths: copy → retried move → start services → self-delete |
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
| FS monitoring | inotify (Linux, fsnotify fallback), FSEvents (macOS CGO), fsnotify (Windows) |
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
4. **AES-256-GCM quarantine** — streamed in 64 KiB chunks (STREAM construction: counter nonce per chunk, last chunk flagged, so truncation, reordering and appended data fail authentication), random per-file key wrapped with a master key derived from the config password via SHA-256
5. **Hot-swap engines** — DBS holds engines behind `sync.RWMutex`. In-flight scans use snapshot; reload swaps atomically
6. **Two-pass short-circuit scan** — Pass 1 runs all engines' hash-based `Scan()` (deterministic, zero FP); first match returns immediately. If no hash match, Pass 2 runs all engines' `ScanHeuristics()` (heuristic, FP-prone); first match returns immediately. Hash matches always take priority over heuristic matches.
7. **PE section hash matching (MDB)** — Both engines parse PE headers on detected PE files, hash each section (MD5+SHA1+SHA256), and check against MDB signature databases. Covers packed/mutated malware where full-file hashes differ but section content signatures match.
8. **Permission resiliency** — walker never crashes on `os.ErrPermission`. Log at Warn/Debug, continue to next file
9. **Stdlib first** — minimal third-party deps. Zig CC for CGO cross-compilation, not raw gcc/clang
10. **Dual output logging** — `slog` structured logging with lumberjack rotation, simultaneous stdout + file via `io.MultiWriter`. Per-component log files via `InitLoggerWithPath`; all loggers share the config `logging` rotation settings
11. **Config paths relative to binary** — all paths resolved from binary's real directory, not CWD. Avoids ambiguity in daemon/service mode
12. **Alert, do not act, on guesses** — only exact hash matches quarantine automatically; pattern matches are reported. Trusted zones are anchored to home directories so a look-alike folder in a web root cannot switch pattern detection off.
13. **Settle, then scan** — a coalescer waits until a file stops changing (bounded by `max_wait`) and rescans once if it changes during a scan, so the final content is always checked and large uploads cost one scan.
14. **Platform-aware self-upgrade** — Linux/macOS: atomic inode rename. Windows: batch trampoline (copies new binary, exits old process, batch swaps + restarts services). Service-aware: only restarts installed services.
