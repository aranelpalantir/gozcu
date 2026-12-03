# Security policy / Güvenlik politikası

## Reporting a vulnerability / Açık bildirme

Please **do not open a public issue** for security problems. Use GitHub's private reporting instead:
**Security tab → "Report a vulnerability"** on this repository. Include steps to reproduce and the Windows/Python version.
I'll acknowledge reports as time allows; this is a hobby project maintained on a best-effort basis.

Güvenlik sorunları için herkese açık issue açmayın; bu deponun **Security sekmesinden → "Report a vulnerability"** ile özel bildirim yapın.

## Supported versions

Only the latest commit on `main` / the latest release.

## Threat model (what the tool does and does not defend)

- The web UI listens on `127.0.0.1` only, validates the `Host` header and requires a per-run random token for every state-changing request. It is **not** meant to be exposed to a network or reverse-proxied.
- Anything running as your user can reach `127.0.0.1`. Without a PIN the tool does not protect itself against software already running on the same machine.
  With the optional **PIN lock** every request (data and actions) needs a session obtained with the PIN; the check is done server-side, the session cookie
  is `HttpOnly` + `SameSite=Strict`, and attempts are throttled. An elevated `Gozcu.exe` keeps the PIN hash in a folder only administrators can access.
  The PIN does not stop software that already has administrator rights (it can terminate the process), and a short numeric PIN is only as strong as its length.
- Actions that change the system (firewall rules, process termination, scheduled task) require the dashboard to be started as administrator.
- Telegram bot tokens are encrypted with Windows DPAPI (current Windows account only) and are never sent back to the browser.

## Known limits

- Without a PIN, any program running as your user can read the dashboard and trigger its actions (the per-run token is served to
  local clients). If Gözcü runs elevated, set a PIN.
- The PIN session cookie is scoped to the host, not the port (a browser rule): another local program that gets you to open its own
  `127.0.0.1:<port>` page in the same browser receives that cookie.
- Keep `Gozcu.exe` in a folder only administrators can write to (e.g. `C:\Program Files\Gozcu`). If standard users can replace the file,
  they gain administrator rights the next time it starts; the Security Check page reports this. The single-file exe also unpacks itself
  into the user's temp folder at start, which other programs of the same user can write to.
- The self-update verifies the download against the SHA-256 published in the same release; the exe is not code-signed.

## Network scanning

The local-network section can send ARP requests across your own subnet and try a fixed list of common TCP ports on one chosen device. Both run only
when you click them, only on private addresses of a network your PC is directly on, and on networks Windows marks as *Public* only after you confirm
that the network is yours. There is no scanning of internet addresses.

## Dual-use note

Gözcü is a defensive/monitoring tool for your **own** computer. Do not use it on systems you do not own or administer.
