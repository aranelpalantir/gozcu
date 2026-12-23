# Gözcü — Windows network & system monitor

![Gözcü](gozcu.svg)

[Türkçe](README.md) · **English**

Gözcü ("watchman" in Turkish; formerly *SysDash*) is a local Windows dashboard that shows what is happening on your machine at a glance:
processes, network connections, per-process traffic, DNS queries and the Windows Firewall. It runs a small web server on `127.0.0.1` only and,
by default, sends nothing off your computer. It goes online only for things you opt into or trigger yourself: **Telegram notifications** (to your own bot),
the **update check** (reads GitHub's public release list; off by default), the **download IP database** button (db-ip.com) the on-demand lookups of the **address inspector** and the **outdated-programs check** (`winget`, only when you press "Check for updates").
Country/ASN lookups use an offline database, so lookups never leave your machine.

> **Status: beta (v0.7.x).** Some admin-only features (country blocking, start-at-boot, firewall restore) have had limited testing.
> The user interface is in **Turkish**. See [SECURITY.md](SECURITY.md) to report bugs or vulnerabilities.

> **Warning:** the dashboard can add/remove firewall rules, cut your internet access and terminate processes. Use it only on your own machine and
> only if you understand what each action does. A firewall backup is taken automatically before risky actions. Provided as is, without warranty (MIT).

## Features

- **Incident file** (Live Feed → Alert history → *Group by program*): alerts of the same program (name + exe path) are collected into one incident with first / last seen, categories, the program's signature and SHA-256, parent chain, addresses it connected to (country / organisation) and the persistence entries it touches. *Download as report* builds a single self-contained HTML file in the browser (every value escaped, a strict CSP in the file). No new monitoring: the data comes from `alerts.jsonl`, the event list and process info.
- **Browser extension audit** (Startup & Services → Browser extensions): reads the extensions of every Chrome, Edge and Brave profile (name, version, id, enabled, store / sideloaded / installed by another program / policy, permissions) read-only and offline, and flags broad permissions (all-sites access, content scripts on every site, `webRequest`, `cookies`, `nativeMessaging`, `debugger`, …). A snapshot comparison (like the persistence watcher) raises an alert for a newly installed extension that is off-store or broadly permissioned, and for an update that widens permissions; the first run is a silent baseline. Gözcü never removes extensions: *Manage in browser* copies the browser's `chrome://extensions/?id=…` address. Firefox is not supported yet.
- **Outdated programs** (Startup & Services → Installed programs): "Check for updates" runs Windows' own package manager `winget` and lists programs with a pending upgrade; each row has an *Update* button that runs `winget upgrade --id <id> --exact` after confirmation. Nothing runs until you press the button (winget goes online). The package id comes from winget's own output and is validated. While Gözcü runs as administrator it refuses to run a per-user, user-writable `winget.exe` elevated (privilege escalation) and shows the command for you to run yourself instead.
- **Move to a safe folder / `Gozcu.exe --install`**: when Gozcu runs as admin but its exe sits in a user-writable folder, the Security Check item gets a **Move to safe folder** button (CLI: `Gozcu.exe --install`, asks for admin). It tightens `%ProgramFiles%\Gozcu\` permissions first (admins write, users read+execute only), copies the exe and verifies its SHA-256, re-registers the "Start at logon" task only if it was already on, and restarts from the new location. The old file is never deleted — its location is reported. `--runtime-tmpdir` was evaluated and not adopted (a fixed folder is either user-writable, gaining nothing, or admin-only, breaking standard users).
- **One-click hardening** (Security Check): items that can be fixed safely and reversibly get a **Fix** button: disabled firewall profiles, firewall logging, SMBv1, Remote Desktop without NLA and a system proxy. Each fix needs admin, shows exactly what will change, is logged as an event, and stores the previous value (`harden_undo.json`) so an **Undo** button can restore it. Everything else is deliberately left manual.
- **Processes:** CPU/memory/IO, digital signature status, parent chain, command line, SHA-256, a 0–100 risk score, and rules for suspicious command lines
  (encoded PowerShell, download-and-run, LOLBin abuse, Office → shell chains).
- **Network:** all TCP/UDP connections, listening ports with a risk database, per-process and per-connection traffic via Windows **ETW** (no driver needed),
  DNS queries per process, country/ASN of remote addresses, daily traffic history.
- **Alerts:** new/unusual destinations, high sustained upload, first-time internet access by a program (no decision while its signature is still unverified; version numbers in names/paths are ignored so updates don't count as new), new countries, beaconing, DGA/DNS-tunnelling patterns,
  suspicious remote ports, unsigned programs going online. Optional desktop and Telegram notifications.
- **Firewall tools:** rule health analysis (over-broad allows, risky listening ports, dead/duplicate/conflicting rules), one-click disable or restrict a rule's
  remote addresses, backup/restore (`netsh advfirewall export/import`), change monitoring, block a program / IP / country, and a one-click "cut internet" switch with an auto-restore timer.
- **Alert management:** per-alert *Mute* (per process + type, reversible, also silences Telegram), a persistent **alert history** (`alerts.jsonl`), and **timed program blocks** (15 min / 1 h / 4 h / permanent, auto-removed).
- **Heat & power:** every 20 s, the CPU's actual performance, frequency, the firmware **performance limit** (a *static* low limit — power profile/BIOS — is told apart from *real throttling* below its usual value and from slowdowns under load; only the latter alert), ACPI temperature (when the machine reports it) and battery state, read from
  Windows performance counters (no admin needed). Samples are fsync'ed to `thermal.jsonl` (7 days) so the state right before a **sudden shutdown** survives it; unexpected shutdowns
  (Kernel-Power 41, last 14 days) are listed with the last sample taken before each one, and raise a high-priority alert on the next start. Many laptops do not report a real CPU temperature; the card says so.
- **Ransomware early warning:** personal folders are watched with directory change notifications (no file contents are read); a burst of extension
  changes, ransom notes or deleted documents replaced by odd-extension copies raises a high-priority alert naming the likely process. Optional
  auto-suspend (off by default).
  **Decoy files** (Settings, off by default): two harmless hidden+system documents are placed at the root of each watched folder, sorting first and last
  (`!!_gozcu-yem-bas.docx`, `zzzz_gozcu-yem-son.xlsx`). If one is modified, renamed or deleted, that alone raises a high-priority alert; merely *reading* them
  (backup / sync tools) does not. Turning the option off deletes only the decoys Gözcü itself recorded and whose content it still wrote. The auto-suspend rule is unchanged.
- **Root certificate watch:** a new trusted root CA (the clearest sign of HTTPS interception) raises an alert; Windows' automatic root updates are ignored.
- **Telegram chat pairing:** if you leave the chat ID empty, Gözcü registers only the chat that sends your bot the pairing code shown in the panel (`/start 123456`) in a private chat; groups and channels are refused.
- **Remote response from Telegram** (separate checkbox in the Telegram dialog, **off by default**): when on, alert messages get inline buttons — *Cut internet (15 min)*, *Suspend process* and *Mute* — received via `getUpdates` long polling. Only presses from the registered chat are accepted; each button carries only a random, per-alert, single-use token that expires after 30 minutes and is held server-side (no pid or command ever goes into the button data); suspend re-verifies that the pid is still the same process (creation time + name) and never touches protected system processes; at most 5 remote actions per hour; every action is logged as an event and answered in Telegram. Killing processes, deleting rules and changing the PIN or settings are never offered remotely. Anyone with access to your Telegram account or phone can press these buttons.
- **Failed logons** (admin): repeated failed logons, password spraying and Remote Desktop logons from the internet raise alerts. Alerts name the logon type and the calling process; the last 24 hours of failures are listed under Security Check.
- **USB:** a never-seen keyboard raises an alert (BadUSB keystroke injectors); USB drive insert/remove is logged.
- **Locked files:** find which process holds a file or folder (Restart Manager), close it with your confirmation and move the item to the Recycle Bin,
  or schedule deletion at the next reboot. System folders are refused and ownership is never taken. Junctions inside a folder
  (e.g. `node_modules` links) are removed as links only; their targets are never touched.
- **Installed programs:** version, publisher, install date and size, a “last 7 days” filter, and uninstall via the program's own uninstaller.
- **Local network:** a persistent device inventory (vendor from the offline IEEE list, names, your labels, “known device”), an alert for every never-seen
  device, gateway impersonation (ARP spoofing) detection, and the ports devices have opened to the internet on your router via UPnP (only a UPnP reply from the default gateway counts as the router; each router's mappings are remembered separately). *Scan network* and
  *check ports* run only when you click them, only on your own LAN; on networks Windows marks as Public they require an explicit “this is my network”
  confirmation tied to the network name and the router's MAC. Internet hosts are never scanned. Wi-Fi encryption (open / WEP / TKIP) is checked too.
- **Address inspector:** click any IP or domain (or type one in the command palette) to see what Gözcü already knows offline — country/ASN, known names,
  which programs talked to it and how much, whether it is blocked — plus one-at-a-time online lookups you trigger yourself: registration data (RDAP, flags
  very young domains), DNS records, the TLS certificate (validated with the Windows chain engine), ping and traceroute. No port scanning of internet hosts.
- **Daily Telegram summary:** pick an hour in the Telegram dialog to get one message a day with the last 24 hours' alerts, what changed on the system,
  CPU/memory, nearly-full disks and the top data users (sent later the same day if the PC was off at that hour).
- **PIN lock:** optional; when set, the dashboard, all data and all actions require the PIN. It is enforced by the server, not the page: while locked not even
  the dashboard page is served, so browser dev tools cannot bypass it. Only a salted hash is stored, the session cookie is HttpOnly, the panel re-locks after
  a configurable idle time, and wrong attempts are throttled with growing delays. An elevated `Gozcu.exe` rewrites and verifies the permissions of
  `%ProgramData%\Gozcu` on every start and stays locked if they cannot be verified. Forgotten PIN: `Gozcu.exe --reset-pin` from an elevated prompt.
- **Tray icon:** left-click opens the dashboard, the tooltip shows the number of active alerts, right-click offers *open* and *quit*
  (disable with `--no-tray` or the `GOZCU_NO_TRAY` environment variable).
- **Persistence watch:** a new startup item, non-Microsoft scheduled task or service (or a changed command) raises an alert on its own, including changes made
  while Gözcü was not running. Version-only changes, one-shot `RunOnce` entries and per-user service suffixes stay quiet.
- **Hidden persistence** (Startup & Services → *Gizli kalıcılık*): lists, read-only, places that run code without appearing in startup lists: `Image File Execution
  Options` / `SilentProcessExit` redirections, `AppInit_DLLs` / `AppCertDlls`, and WMI event subscriptions that run a command or script; plus **Microsoft Defender
  exclusions** (needs admin) and disabled real-time protection. New or changed entries raise an alert; the first run is a silent baseline, so review the list once.
  File and folder exclusions can be added (permanently or for 1 / 4 / 24 hours) and removed there in admin mode; drive roots, Windows, Temp, Downloads and similar are refused.
- **Domain blocking (hosts):** the firewall cannot block by name, so a domain is written to the hosts file tagged `# Gozcu` and removed with one click. Other hosts
  entries are listed; redirects to internet addresses and lines cutting off security/update sites are flagged and can be disabled without deleting them.
  Entries added by anything else raise an alert. Not a general hosts editor; has no effect in browsers using secure DNS (DoH).
- **Resource history:** the overview CPU / memory / network charts can show the last **1 hour / 24 hours / 7 days** besides the live view; per-minute averages
  (plus the per-minute CPU peak) are kept for 7 days in `reshist.jsonl` and survive restarts. For the same range a per-program table shows average CPU,
  the peak minute and when it happened, peak memory and a CPU sparkline (processes with the same name count as one program; `prochist.jsonl`).
- **Settings:** CPU / memory / disk / temperature alert thresholds are adjustable from the dashboard (`settings.json`). The installed version is shown in the
  sidebar; in the prebuilt `Gozcu.exe` (not when run from source) there is a manual *check for updates* link, and an optional daily check (off by default). Nothing is downloaded on its own: when a newer release exists you get a link to the release page and a *download and install* action which,
  after you confirm, downloads the new `Gozcu.exe` from the GitHub release, checks it against the release's SHA-256, swaps it in for the running file and restarts
  on the same port (the old file stays as `Gozcu.exe.old` until the next start). The exe is unsigned, so the hash only proves the download is intact.
- **Other:** one-click download/refresh of the DB-IP Lite country/ASN database, startup items and services, disk usage and large-file finder, security checklist, light/dark theme, command palette (`Ctrl+K`).

## Requirements & running

- Windows 10/11, 64-bit Python 3.10+, and `psutil` (`start.bat` installs it if missing).
- `start.bat` runs it as a normal user; `start-admin.bat` runs it elevated (**recommended** — ETW, firewall and start-at-boot need administrator rights).
- Open `http://127.0.0.1:8799` (the next free port is used if 8799 is busy; override with the `SYSDASH_PORT` environment variable).
- Optional: download the free [DB-IP Lite](https://db-ip.com/db/lite.php) country/ASN files with the button on the *Ağ* (Network) page, or put them in `geodata/` yourself (see [geodata/README.md](geodata/README.md)); without them everything works except the country/organization columns.
- Tests: `python -m pip install -r requirements.txt -r requirements-dev.txt`, then `python -m pytest -q tests` (also run on every push by GitHub Actions).

## Prebuilt .exe (no Python needed)

Download `Gozcu.exe` from [Releases](https://github.com/aranelpalantir/gozcu/releases) and double-click it; the dashboard opens in your browser (no console window).

- **Admin mode:** ETW network monitoring, firewall tools and start-at-boot need administrator rights — right-click → *Run as administrator*, or use the in-app *restart as administrator* button.
- **Your data** (settings, backups, history) lives in `%LOCALAPPDATA%\Gozcu`. Put the optional `geodata` folder there or next to `Gozcu.exe`.
- **SmartScreen / antivirus:** the exe is **not code-signed**, so Windows SmartScreen may warn (*More info → Run anyway*) and some antivirus products may flag PyInstaller-packed tools that touch the firewall/network. Compare against `Gozcu.exe.sha256`, or inspect the code and build it yourself with `build.ps1` (64-bit Python; output `dist\Gozcu.exe`). Release files are built from this repository by GitHub Actions.

## Privacy & local files

Local data files (`telegram.json` — Telegram token encrypted with Windows DPAPI, `nettraffic.json`, `baseline.json`, `fw_snapshot.json`, `thermal.jsonl`, `reshist.jsonl`, `settings.json`, `persist_snapshot.json`, `backups/`) stay on your machine
and are excluded from the repository by `.gitignore`. Firewall rule names keep the legacy `SysDash` prefix so that existing rules are not orphaned after the rename.

## License

MIT. IP data: [IP Geolocation by DB-IP](https://db-ip.com), CC BY 4.0.
