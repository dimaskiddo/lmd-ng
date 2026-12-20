# LMD-NG — Scanning Uploads from Apache2 and NGINX

`lmd-ng hook-scan` checks one uploaded file as it arrives and tells the web server whether to let it through. It takes the place of maldet's `hookscan.sh`, so a host that blocked uploads with maldet and ModSecurity can move to LMD-NG without changing the web server rule.

## What it does and what it does not

- **Blocks before the application sees the file.** ModSecurity runs the check while it handles the request, and a `deny` rule answers the upload with an error.
- **Changes nothing.** The command does not quarantine, send alerts or write to the allowlist. A detection is one line in the log of the user that runs it.
- **Uses the signatures of your database server.** The check goes through DBS, so it matches what real-time protection and `lmd-ng scan` match, with the same allowlist.
- **Is not the only layer.** A file that reaches disk by another way (FTP, an application bug, a deploy) is for real-time protection (RTP). Point RTP at the upload folders as well.

## From MalDet to LMD-NG

| MalDet | LMD-NG |
|---|---|
| `hookscan.sh` (ModSecurity, the default mode) | `lmd-ng hook-scan <file>` (the default `--mode modsec`) |
| `hookscan.sh generic <file>`, `--list`, `--stdin` | `lmd-ng hook-scan --mode generic <file>`, `--list <file>`, `--stdin` |
| Exit 0 clean, 1 error, 2 infected (generic) | The same |
| `hookscan_timeout` (30 s) | `--timeout` (30 s) |
| `hookscan_fail_open` (1) | The default; `--fail-closed` rejects the file instead (modsec mode) |
| `maldet --report hooks` | The log file of the user that runs the hook, lines tagged `source=hook-scan` |
| `scan_clamscan` | `clamav_enabled` on the database server |
| `quarantine_hits` | Not applied: a hook never moves a file. Quarantine is for RTP and `scan` |

Not carried over from maldet: `hookscan_escalate_hits`, the per-user rate limit and the hiding of signature names from non-root callers, the daily hook digest, and the pure-ftpd, ProFTPD and Exim modes. For FTP, let RTP watch the upload folder (it cannot block the upload, and neither could maldet's FTP modes), or call the generic mode from the FTP server's own upload script.

## How the answer is read

ModSecurity runs the program with the file name as its only argument and reads its output. The first character decides, and the program must exit 0:

- ModSecurity 2 (Apache): a first character `1` lets the file through; any other output rejects it and the text is logged. See the [operator reference](https://modsecurity.org/docs/3-reference-manual/3-6-operators/).
- libModSecurity 3 (the NGINX connector): the program must exit 0, print more than one character, and the first one must not be `1` for the rule to match. Output of two or more characters is what `hook-scan` always prints.

So the `modsec` mode prints exactly one line and exits 0:

| Result | Output |
|---|---|
| Clean | `1 OK` |
| Infected | `0 <signature>` |
| Could not be checked | `1 error: <reason>` (let through), or `0 error: <reason>` with `--fail-closed` |

With `--mode generic` each file gets a line, `CLEAN: <path>`, `INFECTED: <signature> <path>` or `ERROR: <reason>`, and the exit code is the worst result: 0, 1 or 2. `--fail-closed` does not change the exit code of this mode; the caller decides what an exit code of 1 means. `--list` and `--stdin` together are refused.

## Set up the hook host

The database server socket is for root, and the full configuration holds secrets, so the web server user does not use them. It gets a small client-only configuration and its own certificate, as a remote client does (see "Remote Client Setup" in [WORKFLOWS.md](WORKFLOWS.md)). A hook may scan files and nothing else: the server refuses reloads from it, and never opens files by path for it. On one machine:

1. On the database server let the hook reach DBS, then restart DBS. Pick one of two ways in `config.yaml`:

   - **A group on the unix socket (no network port).** The web server user's group may connect to the socket, which stays closed to everyone else. Local commands and RTP keep their fast path scans.

     ```yaml
     server:
       socket_group: "www-data"
     ```

     The folder of `socket_path` must let that group enter it (execute permission). The default is the application folder, so check it with `namei -l <socket_path>`.

   - **Loopback TCP next to the unix socket.** Local commands keep the unix socket, and the hook uses a port that only this machine can reach:

     ```yaml
     server:
       network: both
       address: "127.0.0.1:7890"
     ```

   In both ways the hook proves who it is with the certificate of step 2, so a user that is allowed to connect still cannot scan without it.

2. Issue a certificate for the hook, and keep it where only the web server user can read it:

   ```
   sudo lmd-ng cert issue hook --out /etc/lmd-ng/hook/certs
   sudo chown -R www-data: /etc/lmd-ng/hook
   sudo chmod 700 /etc/lmd-ng/hook/certs
   ```

   (Use the user your web server runs as: `www-data` on Debian and Ubuntu, `apache` on RHEL and Fedora, `nginx` for the NGINX packages.)

3. Write the client-only configuration, `/etc/lmd-ng/hook/config.yaml`, owned by that user. It names the server and the certificates and a log file the user can write, and nothing else:

   ```yaml
   app:
     base_path: "/etc/lmd-ng/hook"
   logging:
     level: "info"
     output: "file"
     filepath: "/var/log/lmd-ng-hook/lmd-ng.log"
   server:
     remote_address: "127.0.0.1:7890"
     tls:
       certs_dir: "/etc/lmd-ng/hook/certs"
   ```

   With the group socket, use the socket in place of the address: `remote_address: "unix:/usr/local/lmd-ng/lmd-ng.sock"` (the absolute `socket_path` of the server).

   Make `/var/log/lmd-ng-hook` writable by the same user. The certificate files `ca.crt`, `client.crt` and `client.key` must be directly inside `certs_dir`.

4. Make the program ModSecurity calls. `@inspectFile` takes a program path and passes the uploaded file as its argument, so a three-line wrapper holds the options. Save it as `/usr/local/bin/lmd-ng-hook`, mode 755:

   ```sh
   #!/bin/sh
   exec /usr/local/bin/lmd-ng --config /etc/lmd-ng/hook/config.yaml hook-scan "$1"
   ```

5. Try it as the web server user:

   ```
   sudo -u www-data /usr/local/bin/lmd-ng-hook /etc/hostname
   ```

   It should print `1 OK`. An error such as `1 error: ... not available` means the database server is not reachable with that certificate: check the address, the certificates and that DBS is running.

## Cut a hook off

`sudo lmd-ng cert list` shows every certificate that was issued, and `sudo lmd-ng cert revoke hook` stops the hook one named `hook` from being accepted. The server notices within a second and needs no restart; the wrapper then answers `1 error: ...` (or rejects the upload with `--fail-closed`). To get it working again, issue a new certificate.

## Apache2

Install ModSecurity 2 (`libapache2-mod-security2` on Debian and Ubuntu, `mod_security` on the RHEL family), enable it, and add the rule to its configuration, for example `/etc/modsecurity/lmd-ng.conf` or a file in `conf.d`:

```apache
SecRequestBodyAccess On
SecTmpSaveUploadedFiles On
SecRule FILES_TMPNAMES "@inspectFile /usr/local/bin/lmd-ng-hook" \
    "id:1999999,phase:2,t:none,deny,log,auditlog,severity:2,msg:'Malware upload blocked by LMD-NG'"
```

`SecTmpSaveUploadedFiles On` makes ModSecurity keep each upload in a temporary file while the rule runs; without it `FILES_TMPNAMES` is empty. A blocked upload is answered with 403 and logged in the ModSecurity audit log, where the text after the `0` in the output of `hook-scan` (the signature name) is part of the message. Use `FILES_TMPNAMES` only: the ModSecurity manual warns that `@inspectFile` may not be safe with other variables.

## NGINX

NGINX cannot call a program during an upload by itself. The way to do it is the same ModSecurity rule, through libModSecurity and its NGINX connector, [ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx). The connector is built into NGINX or as a dynamic module that matches your NGINX version (see its README for `--add-module` and `--add-dynamic-module`), then enabled with:

```nginx
modsecurity on;
modsecurity_rules_file /etc/nginx/modsec/lmd-ng.conf;
```

and the rules file holds the same rule as above:

```apache
SecRuleEngine On
SecRequestBodyAccess On
SecTmpSaveUploadedFiles On
SecRule FILES_TMPNAMES "@inspectFile /usr/local/bin/lmd-ng-hook" \
    "id:1999999,phase:2,t:none,deny,log,auditlog,severity:2,msg:'Malware upload blocked by LMD-NG'"
```

Known problems of libModSecurity 3 that affect this rule, taken from its issue tracker, so check them against the version you run:

- With `SecTmpSaveUploadedFiles On` and `SecUploadKeepFiles Off`, one version removed the temporary file before the program ran ([issue 2427](https://github.com/owasp-modsecurity/ModSecurity/issues/2427)). Setting `SecUploadKeepFiles On` is the workaround, and then the files stay on disk after the request, so clear that folder (`SecUploadDir`) regularly.
- One release (3.0.15) created the temporary files with no read permission, so the program could not read them ([issue 3580](https://github.com/owasp-modsecurity/ModSecurity/issues/3580)). If `hook-scan` reports a file it cannot open (`1 error: the file cannot be read`, or `0 error: ...` with `--fail-closed`), look at the mode of the files in `SecUploadDir`.

Without ModSecurity, an NGINX site has two choices. Let RTP watch the upload folders, which cannot stop the upload but removes or reports the file within seconds; or call `lmd-ng hook-scan --mode generic <file>` from the application itself after the upload and refuse the file on exit code 2.

## Test it

1. Fetch the standard anti-malware test file from [eicar.org](https://www.eicar.org/download-anti-malware-testfile/) (a harmless text file every scanner flags). The signatures of LMD-NG must flag it, or use a file you know they flag.
2. Check the program: `sudo -u www-data /usr/local/bin/lmd-ng-hook /path/to/test-file` prints `0 <signature>`.
3. Upload it: `curl -i -F "file=@/path/to/test-file" https://your-site/upload`. Expect `403`, and the signature in the ModSecurity audit log. A normal file must pass.
4. Stop DBS and upload again: the file passes (fail-open) and the hook log shows `Hook scan failed`. Add `--fail-closed` to the wrapper to reject instead, and the upload is refused.

## When it does not work

- **Every upload passes, nothing in the audit log.** `SecTmpSaveUploadedFiles` is missing, or the rules file is not loaded. With NGINX check `modsecurity on` and that `SecRuleEngine On` is in the rules.
- **`1 error: failed to load configuration`.** The user cannot read `/etc/lmd-ng/hook/config.yaml`.
- **`1 error: ... not available` or a TLS error.** DBS is not listening on `server.address` (or the web server group cannot enter the socket folder), or the certificates in `certs_dir` are not those `cert issue` wrote. Run the wrapper by hand as the web server user.
- **The program is never called.** SELinux or AppArmor may stop the web server from running it: allow the web server domain to execute `/usr/local/bin/lmd-ng-hook` and `lmd-ng` and to connect to the loopback port or the unix socket.
- **Large uploads are slow or time out.** The check streams the file to DBS, so it takes as long as a scan of it. Raise `--timeout` in the wrapper, and keep it lower than the timeout of the web server.
