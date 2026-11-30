# Live Response library

Scripts to upload to the Defender for Endpoint Live Response library and run during an investigation. When to run them, and what to look for in the output, is in the field guide: [`docs/live-response.md`](../docs/live-response.md).

| Script | Platform | Changes the device? | Run time |
|---|---|---|---|
| [`Collect-WindowsTriage.ps1`](Collect-WindowsTriage.ps1) | Windows 10/11, Server 2016+ (Windows PowerShell 5.1) | Writes `C:\ProgramData\IR-Triage\<host>-<UTC>.zip` only | 2–15 min, mostly the recent-files sweep |
| [`Remove-UserRegistryValue.ps1`](Remove-UserRegistryValue.ps1) | Windows | Yes, with `-Apply`: removes one value from `HKEY_USERS\<SID>` after a `.reg` backup | Seconds |
| [`collect-linux-triage.sh`](collect-linux-triage.sh) | Linux (bash, GNU tools) | Writes `/var/tmp/ir-triage/<host>-<UTC>.tar.gz` only | 1–10 min, mostly hashing web roots |

## Before an incident

1. Turn on Live Response, Live Response for servers and, unless you sign the scripts, unsigned script execution: **Settings → Endpoints → Advanced features**.
2. Upload the scripts: **Settings → Endpoints → Library management**. Keep the file names: the guide refers to them.
3. Tick **script parameters** on upload and paste the example from the script's header, so analysts see it in the session.
4. Run each one on a test device of every build you support. Nothing here has been run on a live device yet.

## Parameters

Live Response passes `-parameters "…"` to the script. Never use `;` `&` `|` `!` or `$` in it.

### `Collect-WindowsTriage.ps1`

| Parameter | Default | Use |
|---|---|---|
| `-RecentDays <n>` | 14 | How far back the recent-files sweep looks |
| `-ExtraPaths <a,b>` | — | More folders for the sweep, comma-separated, e.g. web roots |
| `-EventLogs` | off | Also export System, PowerShell, Task Scheduler, Defender, WMI, BITS and RDP logs |
| `-CopyOfflineHives` | off | Copy `NTUSER.DAT` for users who are not logged on |
| `-OutDir <path>` | `C:\ProgramData\IR-Triage` | Output folder |

```text
run Collect-WindowsTriage.ps1 &
run Collect-WindowsTriage.ps1 -parameters "-RecentDays 30 -EventLogs" &
getfile "C:\ProgramData\IR-Triage\<host>-<UTC>.zip" &
```

What's in the zip:

| File | Answers |
|---|---|
| `profiles.csv` | User SIDs and whether each hive is loaded |
| `processes.csv` | Process tree with owner, command line, SHA256 |
| `network.csv`, `dns-cache.csv`, `hosts.txt` | Live endpoints by process; recent lookups; redirects |
| `services.csv`, `scheduled-tasks.csv` | Every service binary and task action |
| `registry.csv` | Machine and per-user Run/RunOnce, Winlogon, IFEO debuggers, LSA, RDP settings, RunMRU, TypedPaths, forced extensions, Defender exclusions |
| `com-user-hives.csv` | COM servers registered in user hives (hijacks) |
| `wmi-subscriptions.csv` | WMI event filters, consumers and bindings |
| `local-users.csv`, `local-administrators.csv` | Accounts and who is an administrator |
| `defender-exclusions.csv`, `defender-status.csv` | Exclusions, real-time protection and tamper protection state |
| `startup-folders.csv`, `browser-extensions.csv` | Startup items with hashes; installed extensions with permissions |
| `powershell-history\` | Each user's PSReadLine history |
| `recent-files.csv` | Executables, scripts, archives and configs changed in the window, with SHA256 and Mark-of-the-Web `HostUrl` |
| `rmm-logs\` | AnyDesk and TeamViewer connection logs |
| `eventlogs\` | With `-EventLogs` |
| `collection-log.txt`, `errors.txt` | What ran, how long, and anything that failed silently |

### `Remove-UserRegistryValue.ps1`

| Parameter | Use |
|---|---|
| `-Sid` | The user's SID (`S-1-5-21-…`) from `profiles.csv`, the alert, or `AccountSid` in `DeviceProcessEvents` |
| `-SubKey` | Under the user's hive; must start with `Software\` or `Environment` |
| `-ValueName` | The value to remove |
| `-Apply` | Without it, a dry run |
| `-BackupDir` | Where the `.reg` backup goes |

### `collect-linux-triage.sh`

Positional: web roots (comma-separated, default `/var/www,/srv,/usr/share/nginx/html,/opt`), then days (default 14).

```text
run collect-linux-triage.sh -parameters "/var/www,/srv/app 30" &
getfile /var/tmp/ir-triage/<host>-<UTC>.tar.gz &
```

It deliberately skips `/proc/*/environ` and `.env` files: they hold secrets. Collect them with `getfile` only when you need to know what to rotate.

## Changing a script

- Keep Windows scripts compatible with Windows PowerShell 5.1: no `??`, ternary or `ForEach-Object -Parallel`.
- Keep them read-only unless the name says otherwise, and dry-run by default if they change anything.
- CI parses every `.ps1` with the PowerShell parser and every `.sh` with `bash -n`. That proves syntax, not behaviour: run it on a test device.
- If you change a script in the library, upload it again with **overwrite** ticked.
