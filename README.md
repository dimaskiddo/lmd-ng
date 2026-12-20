# 🛡️ Linux Malware Detect Next Generation (LMD-NG)

**LMD-NG** is a ground-up rewrite of **Linux Malware Detect (LMD/MalDet)**. Built with **Golang and CGO**, LMD-NG brings security logic to **Linux**, **macOS**, and **Windows** with a client-server architecture.

A centralized **Database Signature Service (DBS)** loads signature databases into memory once, while lightweight **Real-Time Protector (RTP)** clients and CLI tools stream data for matching.

---

## ✨ Why LMD-NG?

*   **⚡ Client-Server Architecture:** Centralized signature matching via **DBS** (server) while **RTP** and **On-Demand Scan** act as lightweight clients, reducing memory overhead across multiple nodes.
*   **🕵️ Real-Time Protection:** Native file system monitoring—**inotify** (scan once a file is closed after writing) on Linux, **FSEvents** on macOS (via CGO/Zig) and **fsnotify** on Windows. A file is scanned once, after it stops changing, so a large upload costs one scan, not hundreds.
*   **🔍 On-Demand Scanning:** Manual scans of any directory. Scan CLI acts as a DBS client for centralized, in-memory signatures.
*   **🔄 Intelligent Updates:** Automated signature updates with hot-reload—DBS stays current without restarting active scans.
*   **⬆️ Self-Upgrade:** One-command binary upgrade from GitHub releases. Downloads, stops services, replaces the binary, restarts — with automatic checksum verification.
*   **📦 Archive Scanning:** Looks inside zip, tar, gz, bz2, xz, 7z and rar archives (recognised by content, nested archives included). A detection marks the whole archive, which is quarantined. Password-protected archives are skipped. Limits on depth, size, ratio and time stop archive bombs.
*   **🕸️ Upload Hook Scanning:** `lmd-ng hook-scan` checks an upload while Apache2 or NGINX handles it (ModSecurity `@inspectFile`), as maldet's `hookscan.sh` did, with the same output and exit codes. See [docs/HOOKSCAN.md](docs/HOOKSCAN.md).
*   **🎯 Few False Alarms:** Pattern-based (HEX/NDB/YARA/web-shell score) matches are reported but never quarantine a file on their own; only exact hash matches do. Wine, Proton and Steam folders only get exact-match signatures, files unchanged since their dpkg, rpm or pacman package are trusted, ClamAV's own false-positive lists are honoured, and `lmd-ng allow` clears anything else in one command.
*   **🪶 Low Footprint:** Event coalescing, hash only what the loaded signatures need, skip files unchanged since the last clean scan, hold background scans while the machine is busy, and run services at low CPU and I/O priority.
*   **🩺 Plain-Language Status:** `lmd-ng status` says whether you are protected, what is wrong in words anyone can follow, and the command that fixes it. `lmd-ng doctor` tests the setup for real. Both have `--json` and `--check` for scripts.
*   **📦 Native ClamAV Loader:** Pure Go support for ClamAV databases (`.cvd`, `.cld`, `.ndb`, `.hdb`, `.mdb`). A `.cvd` must carry ClamAV's digital signature, so a forged or damaged download is refused. No `libclamav` or `os/exec` dependencies.
*   **🧹 Disinfection:** With `quarantine.clean: true`, a file whose pattern-based detection has a maldet cleaner rule (the `sed` rules from `maldet-cleanv2.tgz`, downloaded by `lmd-ng update`) is cleaned instead of moved away: the injected code is removed, the copy is scanned again by every engine, and only a clean copy replaces the file. The infected original stays in quarantine (encrypted, marked `[cleaned]`), and a file that does not come out clean, or that matched a hash signature, is handled as before. Rules are read as data and never run as scripts.
*   **📥 Secure Quarantine:** AES-256-GCM encryption in 64 KiB chunks (memory use does not grow with file size), POSIX attribute preservation, short-ID lookup.
*   **🔒 Secure Streaming:** TLS mutual authentication over Unix domain sockets or TCP.
*   **📧 Calm Multi-Channel Alerts:** Email (SMTP), Telegram, Discord, and Slack. Messages say what happened and what to do, repeats are not re-sent, and a burst becomes one summary. An early warning (alert only) fires when many existing documents change in an unusual way at once.
*   **🧬 YARA Rules and Web-Shell Scoring:** LMD's `rfxn.yara` set (about 3,700 rules) and your own `custom.yara` run in pure Go, with no `libyara`, CGO or `os/exec`. The YARA language is supported, with the `math`, `hash`, `string`, `time`, `console`, `pe` and `elf` modules, so rule sets such as signature-base and YARA-Forge load; rules that need `dotnet`, `magic` or `cuckoo` are skipped and counted at start. PHP, JSP, ASP, Perl and Python files also get an obfuscation score that flags packed or request-driven web shells no signature knows yet. Both only alert unless `heuristic_action: quarantine`.
*   **🖥️ Desktop Popups:** `lmd-ng desktop enable` shows alerts in your desktop session at every login: D-Bus notifications on Linux, notification banners on macOS, message boxes on Windows. The daemon only offers alerts on a local socket, and only root and the accounts you list can receive them.
*   **📊 Structured Logging:** Go `slog` with lumberjack rotation.
*   **🌍 Cross-Platform:** Linux, macOS, Windows. No legacy bash dependencies.
*   **🛠️ Zig CGO Toolchain:** Compiled with `CGO_ENABLED=1` using the **Zig compiler** for reproducible cross-platform builds.
---

## 🏗️ Architecture at a Glance

```mermaid
graph TD
    subgraph "DBS Server (Database Signature Service)"
        DB_S["Signature Databases"] --> Engine_S["Memory Loader"]
        Engine_S --> Matcher_S["Pattern Matcher"]
    end

    subgraph "Clients (RTP / Scan CLI)"
        Source["File System Events / Path"]
        
        subgraph "Local Engine (On-Demand Fallback)"
            DB_L["Local DB"] --> Engine_L["Memory Loader"]
            Engine_L --> Matcher_L["Pattern Matcher"]
        end

        Streamer["Data Streamer"]
        
        Source --> Streamer
        Streamer -- "Remote Matching" --> Matcher_S
        Source -- "Local Matching" --> Matcher_L
        
        Matcher_S -- "Detection Result" --> ActionHandler["Action Handler"]
        Matcher_L -- "Detection Result" --> ActionHandler
        
        ActionHandler --> Notifier["Email / Telegram / Discord / Slack"]
        ActionHandler --> Quarantine["Quarantine Manager"]
    end
```

---

## ⚠️ Upgrading

> **Quarantine encryption format changed after v0.2.0.** Files quarantined with
> encryption enabled on affected versions used a broken format and **cannot be
> successfully restored**. Before upgrading, check your quarantined files and try
> restoring them; if restoration fails, remove the affected entries:
>
> ```sh
> lmd-ng quarantine list
> lmd-ng quarantine restore <id>        # or:
> lmd-ng quarantine remove --force <id>
> ```
>
> **Unencrypted quarantine files are unaffected** and restore normally after upgrading.

---

## 🚀 Getting Started

### 📋 Prerequisites

*   **Go** (1.21+)
*   **Make** (For Builds)
*   **Zig** (Required for Cross-Compilation CGO)

---

## 🛠️ Deployment

### 🐳 **Using Container**

1.  **Install Docker** following the [official guide](https://docs.docker.com/get-docker/).
2.  **Run the combined daemon:**
    ```sh
    docker run -d \
      -v /data/to/protect:/data:rw \
      -v /path/to/config.yaml:/usr/local/lmd-ng/config.yaml \
      --name lmd-ng \
      dimaskiddo/lmd-ng:latest
    ```

### 📦 **Using Pre-Built Binaries**

1.  Download the latest release from the [Releases Page](https://github.com/dimaskiddo/lmd-ng/releases).
2.  **Installation & Startup:**

#### 🐧 **Linux / 🍎 macOS**
```sh
chmod +x lmd-ng

# Update signature databases
./lmd-ng update

# Install services (requires sudo)
sudo ./lmd-ng service install dbs
sudo ./lmd-ng service install rtp

# Start services one-by-one
sudo ./lmd-ng service start dbs
sudo ./lmd-ng service start rtp
```

#### 🪟 **Windows**
*(Run from an Administrator Command Prompt)*
```powershell
# Update signature databases
.\lmd-ng.exe update

# Install services
.\lmd-ng.exe service install dbs
.\lmd-ng.exe service install rtp

# Start services one-by-one
.\lmd-ng.exe service start dbs
.\lmd-ng.exe service start rtp
```

### 🔐 Verifying Releases

Release artifacts are published with a `checksums.txt` file. `lmd-ng upgrade`
verifies the downloaded archive against `checksums.txt` automatically before
replacing the binary. To verify a manual download:

```bash
sha256sum -c checksums.txt --ignore-missing
```

### 🏗️ **Build From Source**

```sh
git clone https://github.com/dimaskiddo/lmd-ng.git
cd lmd-ng
make build
# Binary is located in dist/lmd-ng

# Optional: format, vet, lint, test and vulnerability checks
make check
```

---

## 🕹️ Usage & Commands

LMD-NG is managed via a CLI:

### 💂‍♂️ Daemon Services
*   **`lmd-ng daemon`**: Start **DBS** (Server) and **RTP** (Client) in one process.
*   **`lmd-ng daemon dbs`**: Start only the Database Signature Service.
*   **`lmd-ng daemon rtp`**: Start only the Real-Time Protector (monitors file system).

Each daemon component writes to its **own log file** (default `<logs_dir>/lmd-ng-<component>.log`), overridable with `--log-file`.

### 🔍 Scanning & Updates
*   **`lmd-ng scan <path>`**: Perform an on-demand scan. Streams data to the local DBS. Uses the main config log path by default; pass `--log-file` to redirect to a separate scan log.
*   **`lmd-ng update`**: Update signatures and, when something changed, reload the engines in the running DBS.
*   **`lmd-ng upgrade [--force]`**: Self-upgrade binary from GitHub releases. Without `--force`, exits early if already up-to-date.
*   **`lmd-ng status [--json] [--verbose] [--no-color] [--check]`**: Plain-language health report: protected or not, what needs attention and how to fix it. `--check` sets the exit code (0 healthy, 1 worth a look, 2 protection down, 3 the check itself could not run). `--json` keeps stdout pure JSON; log lines go to stderr.
*   **`lmd-ng doctor [--test-notify]`**: Everything `status` checks, plus real tests: folders writable, certificates, disk space, a scan through the server, and optionally a test alert.
*   **`lmd-ng desktop [enable|disable]`**: Popup agent for the current user. Set `notification.desktop.enabled: true` and `users: [<you>]` in the daemon's config, then run `lmd-ng desktop enable` as that user.
*   **`lmd-ng allow file|signature|burst|list|remove`**: Tell LMD-NG to leave something alone after a false alarm. `allow file <path>` recognises the exact content, wherever the file goes. It asks for `--yes` when the file matches a known-malware signature or cannot be checked. `quarantine restore <id> --allow` allows the content from the quarantined copy and then restores it. When run as root, LMD-NG ignores an allowlist that is not owned by root or is writable by others.
*   **`lmd-ng hook-scan [--mode modsec|generic] <file>`**: Check an uploaded file for a web server hook. In the default mode it prints `1 OK` or `0 <signature>` and exits 0, which is what ModSecurity's `@inspectFile` reads; `--mode generic` prints a line per file and exits 0 (clean), 1 (error) or 2 (infected). It quarantines nothing and sends no alert, and needs no administrator rights: it runs as the web server user (setup in [docs/HOOKSCAN.md](docs/HOOKSCAN.md)).
*   **`lmd-ng rtp pause [--for 30m]`** / **`lmd-ng rtp resume`**: Stop checking new and changed files for a while, or until you resume. Without `--for` the pause lasts until `rtp resume`. A restart of the real-time protector (a reboot, or a settings change) ends it, and `status` reports protection as down while it lasts. Files that change during a pause are checked once it ends.
*   **`lmd-ng config get <setting>`**: Show a setting, or every setting of a group such as `notification` (secrets are masked). Needs no password.
*   **`lmd-ng config set <setting> [value...]`**: Change a setting in `config.yaml`. The whole file is checked first, so a value that would stop LMD-NG from starting is refused. Asks for the configuration password; running services reload by themselves, with no restart. A secret setting (password, token, key) asks for its value at the terminal when none is given. Changing `quarantine.encryption_key` is refused while encrypted files are in quarantine, unless you add `--force`.
*   **`lmd-ng config set-password`** / **`lmd-ng config reset-password`**: Set the configuration password (typed twice at a terminal; it cannot be piped in), or change it after typing the current one. Only a hash is kept, in `.lmd-ng-config` beside `config.yaml`.
*   **`lmd-ng cert issue <name> [--out DIR]`**: On the database server, create `ca.crt`, `client.crt` and `client.key` for one remote client.
*   **`lmd-ng cert list` / `cert revoke <name|serial|file>`**: Show the issued client certificates, or cut one off at once (no restart; an open connection is closed at its next request).
*   **`lmd-ng version`**: Display binary version and commit hash.

`rtp pause`, `rtp resume`, `service` (every operation), `allow` (adding or removing), `quarantine restore`, `quarantine remove` and `upgrade` need administrator rights and, once a configuration password is set, that password typed at a terminal. The password belongs to the config file in use (`--config`), and it stops scripts and mistakes rather than an administrator.

`upgrade`, `update`, `version`, `service`, `quarantine`, `allow`, `cert`, `config`, `rtp` and `scan` print a report in the same layout as `status` (marks, sections, "What to do" hints) and take the same `--json`, `--verbose` and `--no-color` flags.

### 🌐 Remote Database Server
RTP and `scan` can use a database server on another machine. On the server set `server.network: both` (or `tcp`) and `server.address: "0.0.0.0:7890"` (and firewall the port), run `lmd-ng cert issue <name>`, and copy the three files into the client's `tls.certs_dir`. On the client set `server.remote_address: "<server>:7890"`. That host keeps no signatures, runs RTP only (`lmd-ng daemon`, `service install`), and keeps its own `allowlist.json`, which is sent along with its scans, however long it is. A web server hook on the same machine can use the unix socket instead: `server.socket_group` lets its group connect, and it scans files and nothing else.

### 📥 Quarantine Management
*   **`lmd-ng quarantine list`**: List all quarantined files.
*   **`lmd-ng quarantine add <file>`**: Manually move a suspicious file into quarantine.
*   **`lmd-ng quarantine restore <id|path> [--force] [--allow]`**: Restore a file to its original location with full attribute preservation. An existing file at the target is never overwritten without `--force`, and a symlink at the target is always refused. An entry marked `[cleaned]` is the infected original of a file that was cleaned in place, so putting it back needs `--force`.
*   **`lmd-ng quarantine restore <id|path> --to <path>`**: Export the file to a custom path for analysis. The file **remains in quarantine** (evidence preserved); the original path is recorded in `<path>.original-path.txt`.
*   **`lmd-ng quarantine remove <id|path>`**: Permanently delete a threat (requires `--force`).

### 📁 Log Files

Each component writes to its own file for easier debugging. All logs rotate with the same settings from the `logging` section of `config.yaml` (`max_size`, `max_backups`, `max_age`, `compress`).

| Component | Default path |
|---|---|
| Combined daemon | `<logs_dir>/lmd-ng.log` (config `logging.filepath`) |
| DBS | `<logs_dir>/lmd-ng-dbs.log` |
| RTP | `<logs_dir>/lmd-ng-rtp.log` |
| On-demand scan | config `logging.filepath` (or `--log-file`) |

---

### ⚙️ Service Management
Manage LMD-NG components as background services (Systemd, Launchd, or Windows Services). Operations require elevated privileges, plus the configuration password once one is set.

Services are installed with a startup **dependency** baked in: `rtp` waits for `dbs` when the `dbs` service is installed on the same host. `rtp` alone installs and starts on its own. Starting `rtp` while an installed `dbs` is not running fails with a clear error. `service install` also bakes in the config path and a per-component log file (override with `--log-file`).

*   **Install Services**:
    *   `lmd-ng service install`: Register **DBS** and **RTP** services.
    *   `lmd-ng service install dbs`: Register only the Database Signature Service (server).
    *   `lmd-ng service install rtp`: Register only the Real-Time Protector (client).
    *   `lmd-ng service install dbs --log-file /var/log/lmd-ng/dbs.log`: Install with an explicit log path.
*   **Control Services**:
    *   `lmd-ng service start [dbs|rtp]`: Start services. If no component is specified, **DBS is started first**, then **RTP**.
    *   `lmd-ng service stop [dbs|rtp]`: Stop services. If no component is specified, **RTP is stopped first**, then **DBS**.
    *   `lmd-ng service restart [dbs|rtp]`: Restart services. If no component is specified, **DBS is restarted first**, then **RTP**.
*   **Uninstall Services**:
    *   `lmd-ng service uninstall`: Stop and remove **DBS** and **RTP** services. **RTP is uninstalled first**, followed by **DBS**.
    *   `lmd-ng service uninstall dbs`: Stop and remove only the Database Signature Service (server).
    *   `lmd-ng service uninstall rtp`: Stop and remove only the Real-Time Protector (client).
*   **Registry check**: every service command queries the OS service registry first. A component that is not installed (or, for `install`, already installed) is reported and skipped with exit code 0.

---

## 🧪 Testing

```sh
go test ./...
```
*Note: Integration tests validate the compiled binary in `dist/`.*

---

## ✍️ Authors

*   **Dimas Restu Hidayanto** - *Initial Work & Architecture* - [DimasKiddo](https://github.com/dimaskiddo)

---

## 🏗️ Dependencies

*   **[Go](https://golang.org/)**
*   **[Zig](https://ziglang.org/)** - CGO cross-compilation
*   **[Cobra](https://github.com/spf13/cobra)** - CLI framework
*   **[Viper](https://github.com/spf13/viper)** - YAML configuration with hot-reload
*   **[robfig/cron](https://github.com/robfig/cron)** - Scheduling for updates and scans
*   **[fsnotify/fsnotify](https://github.com/fsnotify/fsnotify)** - File system watcher (Linux/Windows) and config file reload
*   **[golang.org/x/term](https://pkg.go.dev/golang.org/x/term)** - Terminal password prompt for `lmd-ng config`
*   **[go.yaml.in/yaml](https://github.com/yaml/go-yaml)** - Edits `config.yaml` in place, comments kept
*   **[fsnotify/fsevents](https://github.com/fsnotify/fsevents)** - FSEvents watcher (macOS)
*   **[kardianos/service](https://github.com/kardianos/service)** - OS service management
*   **[godbus/dbus](https://github.com/godbus/dbus)** - Desktop notifications over D-Bus (Linux)
*   **[Microsoft/go-winio](https://github.com/microsoft/go-winio)** - Named pipe for desktop popups (Windows)
*   **[natefinch/lumberjack](https://github.com/natefinch/lumberjack)** - Log rotation

---

## ⚠️ Disclaimer

**DO WITH YOUR OWN RISK (DWYOR)**. This software is provided "as is", without warranty of any kind, express or implied. Use of this software may involve risks, including but not limited to system instability or data loss. The authors are not responsible for any damage caused by the use of this application.

---

## ⚖️ License

Distributed under the **MIT License**. See `LICENSE` for more information.

---
**LMD-NG** — *Next Generation Security for a Modern World.* 🛡️🌐
