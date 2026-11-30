# Live Response — field guide

**Use when** a playbook step needs the device's *current* state, or a file, and the telemetry doesn't have it: what is running now, what is set to run at boot, the payload itself, a log the sensor never saw.
**Goal:** collect before you change anything, then remove exactly what the investigation found, and leave a record of every command.

Live Response is Defender for Endpoint's remote shell. It runs as SYSTEM (root on Linux and macOS) through the Defender sensor, and it keeps working while a device is isolated. Every command is logged in the session's **Command log** and in the **Action center**.

| Playbook | Open Live Response when | Go to |
|---|---|---|
| [ClickFix](clickfix-playbook.md) | The paste isn't in telemetry, the payload is still on disk, or you need the reimage decision | [ClickFix](#clickfix) |
| [Malicious attachment](attachment-playbook.md) | The file is on disk or ran | [Malicious attachment](#malicious-attachment) |
| [Hands-on-keyboard intrusion](hok-playbook.md) | Always, from step 1 | [Hands-on-keyboard intrusion](#hands-on-keyboard-intrusion) |
| [Teams vishing and helpdesk impersonation](teams-vishing-playbook.md) | A remote support session ran | [Teams vishing](#teams-vishing-and-helpdesk-impersonation) |
| [PHP2Shell and Node2Shell](webrce-playbook.md) | Verdict is `Post-exploitation` or `Unusual … activity` | [PHP2Shell and Node2Shell](#php2shell-and-node2shell) |
| [Business email compromise](bec-playbook.md) | The user's own device is the suspected source of the token | [BEC](#business-email-compromise) |
| [Device code phishing](devicecode-playbook.md) | Rarely; to recover the lure from the victim's browser | [Device code phishing](#device-code-phishing) |

Library scripts used below: [`live-response/`](../live-response/README.md).

---

## Quick reference

The first session on a Windows device, in order. Each step is explained under [Standard collection](#standard-collection).

```text
0  connect · one session per device: if it won't connect, check the Action center for another analyst's
1  processes -output json            what runs now: name, PID, parent, command line
2  connections -output json          who it talks to now
3  persistence                       everything set to start
   scheduledtasks · services · startupfolders
4  run Collect-WindowsTriage.ps1 &   the rest in one zip (2–15 min)
   getfile "<zip path it prints>" &
5  fileinfo "<path>"                 for each suspicious file: hashes, signer
   getfile "<path>" &                collect it
   analyze file "<path>"             verdict from Microsoft's engines
6  remediate …                       only when the investigation is complete
7  disconnect · copy the command IDs into the ticket
```

| Rule | Why |
|---|---|
| Collect before you remediate | `remediate`, reimage and uninstall destroy evidence |
| Isolate first if the attacker is active | Live Response still works; the attacker's channel doesn't |
| Volatile first | Processes and connections are gone at the next reboot; files aren't |
| One coordinated eviction | Piecemeal removal tips off an operator who is still inside ([HOK rule 5](hok-playbook.md#before-you-start)) |
| Never run the attacker's binary | `analyze` and `getfile` it instead |
| Ctrl+C only stops the portal | The command carries on on the device. Changing commands like `remediate` may still finish |

---

## Before you need it

### Turn it on

Set once, by someone with **Manage portal system settings**, in **Settings → Endpoints → Advanced features**:

| Setting | Needed for |
|---|---|
| Live Response | Any session |
| Live Response for servers | Sessions on Windows Server and Linux servers |
| Live response unsigned script execution | Running the library scripts unsigned. Alternatively, sign them with your code-signing certificate and leave this off |

Licence: **Defender for Endpoint Plan 2**. Plan 1 has no Live Response.

Supported: Windows 10 1709+ (with the listed updates), Windows 11, Windows Server 2012 R2/2016 (unified agent), 2019, 2022+, macOS (sensor 101.43.84+) and Linux (sensor 101.45.13+).

**Devices onboarded in restricted mode** (high-value assets) never run Live Response scripts, and may not allow Live Response at all. Check in Advanced Hunting:

```kql
// Advanced Hunting. Which devices restrict response actions? // VERIFY the table: Microsoft names the property, not the table
DeviceInfo
| where Timestamp > ago(1d)
| summarize arg_max(Timestamp, *) by DeviceId
| where isnotempty(RestrictedDeviceSecurityOperations)
| project DeviceName, RestrictedDeviceSecurityOperations
```

### Permissions

| Unified RBAC permission | Allows | Give to |
|---|---|---|
| Security operations → **Basic live response** | Start a session; read-only commands; `getfile` | Tier 1 |
| Security operations → **Advanced live response** | `run`, `putfile`, `remediate`, `analyze`, `library`, `undo` | Tier 2 and above |
| Security data → **File collection** | Collect files, including executables | With advanced |
| Authorization and settings → **Core security settings** | Upload to the library from inside a session | Script maintainers (anyone can upload from the Library management page) |

### Upload the library scripts

Upload these before an incident, from **Settings → Endpoints → Library management** or **Upload file to library** in a session. File names may use only letters, digits, `-`, `_` and `.`.

| Script | Platform | Collects or does |
|---|---|---|
| [`Collect-WindowsTriage.ps1`](../live-response/Collect-WindowsTriage.ps1) | Windows | Processes, network, DNS cache, services, tasks, machine and **per-user** autoruns, RunMRU/TypedPaths, user-hive COM, WMI subscriptions, accounts, Defender exclusions, browser extensions, PowerShell history, recent files with hash and Mark-of-the-Web, AnyDesk/TeamViewer logs. Optional event logs |
| [`Remove-UserRegistryValue.ps1`](../live-response/Remove-UserRegistryValue.ps1) | Windows | Removes one value from `HKEY_USERS\<SID>` after a `.reg` backup. Dry run unless `-Apply` |
| [`collect-linux-triage.sh`](../live-response/collect-linux-triage.sh) | Linux | Processes (deleted binaries, working folders), sockets, users and sudoers, SSH keys, histories, cron, systemd, profiles and preload, recent files in web roots and staging folders with SHA256, web server log tails, segfault lines |

Details and parameters: [`live-response/README.md`](../live-response/README.md).

---

## Commands

What each command is for in an investigation. `help <command>` in a session gives the exact syntax. W = Windows, M = macOS, L = Linux.

### Look — basic permission

| Command | W M L | Use it to | Notes |
|---|---|---|---|
| `processes` | ✓ ✓ ✓ | See what runs now. `processes -name <name>`, `processes -pid <PID>` | `-output json` shows more fields than the table |
| `connections` | ✓ – – | See live connections and the owning process | Linux: use the triage script (`ss`) |
| `persistence` | ✓ – – | List every known autostart point at once | Compare with what telemetry says was *created* |
| `scheduledtasks` | ✓ – – | List tasks, or one: `scheduledtasks "<folder>\<name>"` | |
| `services` | ✓ – – | List services and their binaries | |
| `startupfolders` | ✓ – – | List files in startup folders | |
| `registry` | ✓ – – | Read a key, or a value with `\\` before the value name | Runs as SYSTEM: `HKEY_CURRENT_USER` is SYSTEM's hive. Use `HKEY_USERS\<SID>\…` for a user // VERIFY in your tenant |
| `drivers` | ✓ – – | List drivers | Bring-your-own-vulnerable-driver cases |
| `dir` | ✓ ✓ ✓ | List a folder. `dir -full_path` | |
| `findfile` | ✓ ✓ ✓ | Find a file by name anywhere | Up to 30 minutes |
| `fileinfo` | ✓ ✓ ✓ | Hashes, size, signer, times | Files up to 30 GB |
| `getfile` | ✓ ✓ ✓ | Download a file. Add `&` to run in the background, `fg <ID>` to return | Up to 3 GB. Locked, sparse, empty, virtual and reparse-point files fail; collect those with a script |
| `jobs`, `fg`, `status` | ✓ ✓ ✓ | Manage background commands | |

### Act — advanced permission

| Command | W M L | Use it to | Notes |
|---|---|---|---|
| `run <script>` | ✓ ✓ ✓ | Run a PowerShell or Bash script from the library. `-parameters "…"` | Never use `;` `&` `\|` `!` `$` in parameters. 30-minute limit in a session (10 via the API). Not on restricted-mode devices |
| `putfile <file>` | ✓ ✓ ✓ | Copy a library file to the device | Deleted at reboot unless `-keep`. Windows 300 MB, others 10 MB |
| `analyze file <path>` / `analyze process <PID>` | ✓ – – | Get a verdict from Microsoft's engines | Sends the file for analysis: follow your sample-sharing rules for documents |
| `remediate <type> <target>` | ✓ ✓ ✓ | Delete a file; stop a process and delete its image; stop a service and delete its image; delete a registry entry; remove a task; delete a startup item | `-auto` runs the prerequisite command. **No `HKEY_USERS`** — see [below](#remove-a-per-user-persistence-value) |
| `remediate list` | ✓ ✓ ✓ | Everything remediated in the session | Copy into the ticket |
| `undo <type> <target>` | ✓ – – | Restore something remediated (file, registry, scheduled task) | |
| `collect` | – ✓ ✓ | Investigation package from macOS and Linux | Windows: use the device page action |
| `scan` | – ✓ ✓ | Quick antivirus scan | Windows: device page action |
| `isolate`, `release` | – ✓ – | Isolate a Mac from inside the session | Windows and Linux: device page |
| `library` | ✓ ✓ ✓ | List or delete library files | |

**Limits:** 30 minutes idle and the session closes. Each command has 10 minutes, except `getfile`, `findfile` and `run` (30). One session per device. Five sessions per analyst. 50 sessions per tenant. Slow links can time out on large `getfile`s under 3 GB — split the file with a script first.

---

## Standard collection

### Windows

1. **Connect.** A device allows one session; if it is taken, find the other analyst in the Action center.
2. **`processes -output json`** — read name, PID, parent, command line and user. Mark anything in a user-writable path, a signed binary in an odd folder, shells under Office, browsers, `explorer.exe` or a remote tool.
3. **`connections -output json`** — external addresses and the owning PID. Join to step 2 by PID.
4. **`persistence`**, then `scheduledtasks`, `services`, `startupfolders` for detail.
5. **`run Collect-WindowsTriage.ps1 &`** — everything else, including the user hives that `registry` can't see as `HKEY_CURRENT_USER`. Add `-parameters "-RecentDays 30"` for older intrusions, `"-EventLogs"` when you need RDP, PowerShell or Task Scheduler logs. The last lines print the zip path and its SHA256.
6. **`getfile "<zip>" &`** and keep working.
7. For each suspicious file: `fileinfo`, `getfile`, then `analyze file`.

The **investigation package** (device page) overlaps steps 2–5 and also has Prefetch and the Security event log. Take both on a device you may reimage: the package is a snapshot, the script adds per-user state and recent files.

### Linux

1. **`processes`** — read parents. A shell, `curl`, `wget` or an unknown binary under `php-fpm`, `apache2`, `httpd`, `nginx` or `node` is the finding.
2. **`run collect-linux-triage.sh -parameters "<web roots, comma-separated> <days>"`**, e.g. `"/var/www,/srv/app 30"`.
3. **`getfile <archive> &`**.
4. **`collect`** for the investigation package.
5. `findfile`, `fileinfo` and `getfile` for each file the archive's `recent-files.txt` flags.

### macOS

`processes`, `collect` (investigation package), `findfile`, `fileinfo`, `getfile`. No triage script ships for macOS in this handbook. `isolate` and `release` work from inside the session.

---

## By playbook

### ClickFix

[Playbook](clickfix-playbook.md) · the user pasted and ran the command themselves; the payload is usually a stealer.

| Step | Live Response | What bad looks like |
|---|---|---|
| [1 Confirm](clickfix-playbook.md#1-confirm--5-min) | `registry HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` — `<SID>` is `AccountSid` from the alert or `clickfix.kql` | `powershell`, `mshta`, `curl`, `cmd /c` text in a value. The triage script saves the same as `registry.csv` |
| [2 Other surfaces](clickfix-playbook.md#2-other-paste-surfaces--10-min) | `…\Explorer\TypedPaths` the same way. PowerShell console: `getfile "C:\Users\<user>\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"` | A command in the address bar; the pasted line in PSReadLine history when the victim was told to "open PowerShell" |
| [4 Payload](clickfix-playbook.md#4-lure-and-payload) | `processes -name <LOLBin or payload>`, `connections`, then `fileinfo` / `getfile` / `analyze file` on the payload | Payload still running with an outbound connection. `recent-files.csv` `HostUrl` names the download site |
| [5 What it took](clickfix-playbook.md#5-what-it-took--15-min) | `dir "C:\Users\<user>\AppData\Local\Temp"` and the folders the timeline names; `getfile` any archive | A `.zip` or `.7z` written minutes after the paste, next to copies of browser `Login Data` or `Cookies` |
| [7 Persistence](clickfix-playbook.md#7-persistence--the-reimage-decision) | `persistence`, `scheduledtasks`, `startupfolders`; triage `registry.csv` (per-user Run), `com-user-hives.csv`, `browser-extensions.csv`; `registry HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist` (and `…\Microsoft\Edge\…`) | Anything created after the pivot; a user-hive COM server in `AppData`; a force-installed extension you didn't deploy |
| [Contain](clickfix-playbook.md#contain) 6 | `registry "HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"` (and `Processes`, `Extensions`); triage `defender-exclusions.csv` | An exclusion for the payload folder or a LOLBin |

**Reimage decision:** anything in step 5 or step 7 means reimage, per the playbook. Collect first; then the remediation in [Remediate](#remediate) is only to stop harm until the rebuild.

### Malicious attachment

[Playbook](attachment-playbook.md) · from mail to the endpoint by `SHA256`.

| Step | Live Response | What bad looks like |
|---|---|---|
| [4 Did anyone open it](attachment-playbook.md#4-did-anyone-open-it) | `findfile <attachment name>`; classic Outlook saves opened attachments under `C:\Users\<user>\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\` | The file present outside the mail cache: extracted, saved to Downloads or Desktop |
| [5 Endpoint impact](attachment-playbook.md#5-endpoint-impact) | `fileinfo` (confirm the SHA256 matches mail), `getfile`, `analyze file`; `processes` for anything it started; then the [ClickFix](#clickfix) rows 4–7 — the payload behaves the same however it arrived | A child process of Office, a script host or `rundll32` still running; files written by it in `recent-files.csv` |
| [Contain](attachment-playbook.md#contain) 2 | Isolate from the device page; collect; then `remediate file "<path>"` for every copy `findfile` shows | |

### Hands-on-keyboard intrusion

[Playbook](hok-playbook.md) · a person is, or was, on the device. Assume they can see new processes: Live Response actions are run by the Defender sensor (`SenseIR.exe` on Windows // VERIFY), which an operator watching the process list can notice.

| Step | Live Response | What bad looks like |
|---|---|---|
| [0 Is a person here](hok-playbook.md#0-is-a-person-here-now--15-min) | `processes -output json`, `connections -output json` | Interactive shells with no admin ticket; `rdpclip.exe` in a session you can't account for; a remote tool or tunnel (`ngrok`, `cloudflared`, `chisel`) with a live connection |
| [1 Contain and preserve](hok-playbook.md#1-contain-and-preserve--15-min) | Isolate (device page), then the [Windows](#windows) or [Linux](#linux) sequence. Add `-EventLogs` | — |
| [3 Connections](hok-playbook.md#3-connections-before-during-after--30-min) | `connections`; triage `network.csv`, `dns-cache.csv`, `hosts.txt` | Established connections to addresses telemetry never showed; a `hosts` entry redirecting a security or update domain |
| [6 Persistence](hok-playbook.md#6-persistence--15-min) | `persistence`, `scheduledtasks`, `services`, `startupfolders`, `drivers`; triage `wmi-subscriptions.csv`, `registry.csv` (IFEO debuggers, Winlogon, LSA, RDP settings), `local-administrators.csv`. Linux: `cron/`, `systemd-changed.txt`, `ssh/`, `profiles/`, `sudoers*` | The step-6 list in the playbook. This shows what is **there now** — the playbook's telemetry shows what was **created**. Use both |
| [7 Files](hok-playbook.md#7-files--30-min) | `findfile` on each name from `hok-files.kql`; `dir` the staging folders; `getfile` archives and tools | Archives in `C:\PerfLogs`, `C:\Users\Public`, `ProgramData`; renamed `7z.exe` or `rar.exe` |
| [8 What left](hok-playbook.md#8-what-left-the-device--30-min) | `findfile rclone.conf`, then `getfile` it; `findfile` for the transfer tool | `rclone.conf` names the attacker's cloud account — give it to the provider for takedown |
| [Contain and evict](hok-playbook.md#contain-and-evict) 5 | [Remediate](#remediate), in one pass, after the register is complete | — |

### Teams vishing and helpdesk impersonation

[Playbook](teams-vishing-playbook.md) · a fake helpdesk got the user to start a remote support session. Quick Assist runs as the user, so what the operator typed sits under `explorer.exe` or a shell, not under the tool.

| Step | Live Response | What bad looks like |
|---|---|---|
| [3 Remote tool](teams-vishing-playbook.md#3-remote-support-tool-launches-tied-to-the-user-and-window) | `processes -name QuickAssist.exe` (and `AnyDesk.exe`, `TeamViewer.exe`, `ScreenConnect.ClientService.exe`, `client32.exe`, `rustdesk.exe`); `connections` | A tool still connected after the user said the call ended; a tool installed in `AppData` or `ProgramData` that IT doesn't deploy |
| [Evidence to preserve](teams-vishing-playbook.md#evidence-to-preserve) | Triage zip `rmm-logs\` (AnyDesk `ad.trace`, `ad_svc.trace`, `connection_trace.txt`; TeamViewer `Connections_incoming.txt`) or `getfile` each. Quick Assist keeps almost nothing locally | Inbound connection IDs and times that match the call |
| [5 Download and execute](teams-vishing-playbook.md#5-powershell-download-and-execute-and-suspicious-children-of-the-remote-tool) | PSReadLine history (see [ClickFix](#clickfix) row 2); `recent-files.csv` with `HostUrl` | `iwr`, `curl`, `bitsadmin` lines during the session window |
| [6 Side-loading and persistence](teams-vishing-playbook.md#6-dll-side-loading-and-persistence-after-the-session) | `dir` the folder holding the signed program; `fileinfo` the `.exe` **and** each `.dll` next to it; `getfile` the DLLs; `analyze file`. Then `persistence`, `scheduledtasks`, `services`, triage `registry.csv` | A signed binary in a user folder beside an unsigned DLL written in the same minute; a run key or task pointing at it |
| [8 Staging and exfiltration](teams-vishing-playbook.md#8-data-staging-and-exfiltration) | `findfile rclone.conf`, `findfile rclone.exe`; `getfile` the config | As [HOK step 8](#hands-on-keyboard-intrusion) |
| [Actions](teams-vishing-playbook.md#actions) | After collection: `remediate process <PID>` for a live remote session; `remediate service <name>` for an installed RMM service; `remediate file` for its binary | — |

### PHP2Shell and Node2Shell

[Playbook](webrce-playbook.md) · code ran as the web server's user. Most of these are Linux; IIS hosting PHP or Node is the Windows case.

| Step | Live Response | What bad looks like |
|---|---|---|
| [1 Confirm](webrce-playbook.md#1-confirm--10-min) | `processes` (Linux and Windows) | `sh`, `bash`, `curl`, `wget`, `python`, `perl` or a binary in `/tmp` or `/dev/shm` whose parent is `php-fpm`, `apache2`, `httpd` or `node`. `processes-deleted-exe.txt` in the triage archive: a running binary deleted from disk |
| [3 Reconstruct](webrce-playbook.md#3-reconstruct--30-min) | `run collect-linux-triage.sh -parameters "<web roots> 14"`, `getfile` the archive; `collect` | `crashes.txt` segfault lines at the attempt times; web log tails in `weblogs/` around them |
| [4 Persistence](webrce-playbook.md#4-persistence--15-min) | From the archive: `recent-files.txt` (scripts in the web root, hashed), `cron/`, `systemd-changed.txt`, `ssh/`, `profiles/` (look at `ld.so.preload`). `getfile` each web shell | A `.php` or `.js` written into the web root after the pivot; a crontab for `www-data`, `apache` or `nginx`; a new `authorized_keys` line |
| [5 Reach](webrce-playbook.md#5-reach--30-min) | List what the web user could read; `getfile` the app's `.env` or config **only** if you need it to know what to rotate — store it as a secret | Database and cloud credentials in config files: rotate all of them, per the playbook |
| [Contain](webrce-playbook.md#contain) 2, 4 | Collect first. Then `remediate file <web shell>`, `remediate process <PID>` for miners or shells. Cron and systemd entries: remove with your configuration tooling or rebuild — `remediate` covers files and processes on Linux | — |

Windows (IIS): `run Collect-WindowsTriage.ps1 -parameters "-ExtraPaths C:\inetpub\wwwroot"` (and any other site roots); `getfile` `C:\inetpub\logs\LogFiles\W3SVC<n>\u_ex<yymmdd>.log` for the attempt days; `getfile` each new `.aspx`, `.ashx` or `.php` in the root.

### Business email compromise

[Playbook](bec-playbook.md) · mostly a mailbox investigation; Live Response only helps when the token came from the user's own device.

| Step | Live Response | What bad looks like |
|---|---|---|
| [3 How they got in](bec-playbook.md#3-how-they-got-in) | If there is no odd sign-in and the user's device has stealer or ClickFix alerts, work that device with the [ClickFix](#clickfix) rows 4–7 | A stealer's staged archive or a forced browser extension: the session token left from there |

Inbox rules, forwarding and delegation live in Exchange Online, not on the device. Live Response can't see or remove them.

### Device code phishing

[Playbook](devicecode-playbook.md) · an identity attack. The victim's device usually holds nothing the logs don't, and a device the attacker registered isn't onboarded, so Live Response can't reach it.

| Step | Live Response | What bad looks like |
|---|---|---|
| [5.9 Lure delivery](devicecode-playbook.md#59-lure-delivery) | When the lure arrived outside mail and Teams (WhatsApp, Signal, a web chat) and the user can't show it: `getfile` the browser history, e.g. `C:\Users\<user>\AppData\Local\Microsoft\Edge\User Data\Default\History` | A visit to the lure page just before `microsoft.com/devicelogin`. The file is locked while the browser is open — ask the user to close it, or rely on `DeviceNetworkEvents` |
| [Evidence to capture](devicecode-playbook.md#evidence-to-capture-before-deleting-anything) | Not normally needed | — |

If a ClickFix or stealer alert sits on the same user, the token may not have come from a device code at all: work that device with [ClickFix](#clickfix).

---

## Remediate

### Order

1. **The register is complete.** Every device and account the playbook found is listed ([HOK](hok-playbook.md#before-you-start)).
2. **Evidence is collected** from every device: triage output, files, investigation package, timeline export.
3. **Identity first, then the device**, at the same time across devices. Revoke sessions and reset before you remove the operator's tools, or they come back through the account.
4. On each device: stop processes, then remove persistence (services, tasks, run keys, startup items, WMI), then delete files.
5. `remediate list` into the ticket.
6. **Verify:** re-run the playbook's persistence query and `persistence` in a new session. Nothing created since the pivot should remain.
7. Reimage where the playbook says so. Remediation is to stop harm until then, not a replacement.

| Entity | Command | Notes |
|---|---|---|
| Process | `remediate process <PID>` | Stops it and deletes its image file — collect the image first |
| Service | `remediate service <name>` | Stops it and deletes the binary |
| Scheduled task | `remediate scheduledtask "<folder>\<name>"` | Collect the task's action target separately |
| File | `remediate file "<path>"` | Use `-auto` when it asks for a prerequisite |
| Machine registry value | `remediate registry …` | Check the form with `help remediate` // VERIFY |
| User registry value | [`Remove-UserRegistryValue.ps1`](#remove-a-per-user-persistence-value) | `remediate` doesn't support `HKEY_USERS` |
| WMI subscription | No command. Remove with a script or reimage | List them with the triage script |

### Remove a per-user persistence value

`remediate` doesn't support `HKEY_USERS` (a known issue), and `HKEY_CURRENT_USER` in a session is SYSTEM's hive. For a run key the operator set in the user's hive:

```text
run Remove-UserRegistryValue.ps1 -parameters "-Sid <SID> -SubKey Software\Microsoft\Windows\CurrentVersion\Run -ValueName <name>"
run Remove-UserRegistryValue.ps1 -parameters "-Sid <SID> -SubKey Software\Microsoft\Windows\CurrentVersion\Run -ValueName <name> -Apply"
getfile "<backup .reg path it prints>"
```

The first run is a dry run. The user must be logged on, so their hive is loaded. Only `Software\…` and `Environment` keys are accepted.

### Undo

`undo file "<path>"`, `undo registry <key>\<value>`, `undo scheduledtask "<folder>\<name>"` restore Windows entities removed in a session. For a user-hive value, import the `.reg` backup.

---

## Other device actions

Not Live Response, but on the same device page, and often the better choice.

| Action | Use instead of Live Response when | Notes |
|---|---|---|
| Isolate device | Always first if the attacker is active | Live Response keeps working. Selective isolation keeps Outlook and Teams. On long cases check it is still in place ([HOK step 1](hok-playbook.md#1-contain-and-preserve--15-min)) |
| Contain device | The operator uses an **unmanaged** device | Onboarded devices refuse its traffic |
| Collect investigation package | You want a standard snapshot fast, including Prefetch and the Security log | Windows from the device page; macOS and Linux also via `collect` |
| Restrict app execution | Malware keeps relaunching and you can't isolate | Allows only Microsoft-signed code. Run collection scripts **before** applying it: under the code integrity policy PowerShell may run them in Constrained Language Mode // VERIFY |
| Stop and quarantine file | The same file is on many devices | Works tenant-wide from the file page |
| Collect file (file page) | You only need the sample | Separate permission from `getfile` |
| Run antivirus scan | After removal, as a check | |

---

## At scale: the API

To run the same collection on many devices, use `POST https://api.security.microsoft.com/api/machines/<DeviceId>/runliveresponse` with permission `Machine.LiveResponse`. Commands run in the order `PutFile`, `RunScript`, `GetFile`; a failure stops the rest.

```json
{
  "Commands": [
    { "type": "RunScript", "params": [ { "key": "ScriptName", "value": "Collect-WindowsTriage.ps1" },
                                       { "key": "Args", "value": "-RecentDays 7" } ] }
  ],
  "Comment": "<incident ID> triage"
}
```

Then fetch the zip with a second call: `GetFile` with the path the script printed (escape backslashes). Limits: 10 calls a minute, 50 concurrent sessions, `RunScript` stops after 10 minutes (use `-RecentDays` to keep the script inside it), and an offline device queues for 2 hours. Sessions started from the device page don't appear in the MachineActions API.

---

## Evidence handling

- **Hash on arrival.** Compare the SHA256 from `fileinfo` (or the script's printed hash) with the file you downloaded.
- **Store in the case store**, never in this repository: CI rejects `.csv`, `.tsv` and `results/`, and triage output is tenant data.
- **Treat secrets as secrets.** `.env` files, `rclone.conf` and browser databases hold credentials.
- **The record** is the Command log (session) and the Action center (device). Copy the command IDs and `remediate list` into the ticket.
- **Clean up** the triage output on devices that will not be reimaged: `remediate file "C:\ProgramData\IR-Triage\<zip>"` or `/var/tmp/ir-triage/<archive>`.

## Ticket

- Device, session start and end (UTC), analyst
- Each command that informed a decision, with its ID
- Files collected: path, SHA256, where they are stored
- Library scripts run, with parameters
- `remediate list` output, and what you verified afterwards
- Anything you could not collect, and why (locked, restricted device, offline)

## Limits

- Live Response shows the device **now**. Deleted files, killed processes and old connections need telemetry, the timeline or the investigation package.
- `HKEY_CURRENT_USER` in a session is SYSTEM's hive, not the user's. Logged-off users' hives are not loaded; the triage script can copy them with `-CopyOfflineHives`.
- `getfile` can't read locked files (loaded hives, open browser databases, the `$MFT`).
- Restricted-mode devices never run scripts.
- `connections`, `persistence`, `registry`, `services` and `scheduledtasks` are Windows only.
- Nothing here has been run against a live tenant. The commands follow Microsoft's documentation; the scripts are syntax-checked by CI, not tested on a device. Try each script on a test device before an incident.

## Sources

- Microsoft — [Investigate entities on devices using live response](https://learn.microsoft.com/defender-endpoint/live-response) (commands, platforms, limits, library)
- Microsoft — [Live response command examples](https://learn.microsoft.com/defender-endpoint/live-response-command-examples) (`registry`, `remediate`, `run` parameters, `HKEY_USERS` known issue)
- Microsoft — [Run live response commands on a device (API)](https://learn.microsoft.com/defender-endpoint/api/run-live-response)
- Microsoft — [Take response actions on a device](https://learn.microsoft.com/defender-endpoint/respond-machine-alerts) (isolation, restrict app execution, investigation package)
- Microsoft — [Restrict response actions on high-value assets](https://learn.microsoft.com/defender-endpoint/restrict-response-actions-high-value-assets) (restricted mode, `RestrictedDeviceSecurityOperations`)
- Microsoft — [Unified RBAC permissions](https://learn.microsoft.com/defender-xdr/custom-permissions-details) (Basic and Advanced live response)
