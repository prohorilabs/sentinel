# SENTINEL

A log analyzer that finds attacks in server logs, from [Prohori Labs](https://prohorilabs.github.io/).
Load your logs, and SENTINEL shows what happened: password guessing, web attacks, new admin
accounts, wiped logs, on a timeline and mapped to [MITRE ATT&CK](https://attack.mitre.org/).

**Version 0.1 (stage 1).** Plain HTML, CSS and JavaScript. No build step, no server, no tracking:
everything runs in the browser and your logs never leave your device.

> Only analyze logs from systems you own or have permission to look at.

## What's in it

- **Reads** Linux login logs (`auth.log`, `secure`, classic or ISO timestamps), web server access
  logs (nginx and Apache common/combined format), Windows Security events as JSON (from
  PowerShell's `Get-WinEvent`) or CSV (from Event Viewer), and JSON lines. You can load several
  logs at once; SENTINEL reads them together.
- **20 detection rules**: brute force, password spraying, login after many failures, remote root
  or Administrator login, logins at odd hours, sudo refusals, root shells, new accounts, accounts
  added to admin groups, wiped logs and shell history, downloads piped into a shell, suspicious
  PowerShell (with encoded commands decoded), new Windows services, SQL injection, path traversal,
  command injection, cross-site scripting, directory scanning, attack tools and secret file probes.
  Each rule can be turned off or tuned, and your choices are saved in your browser.
- **Session linking**: actions with no address (sudo, useradd, PowerShell) are tied back to the
  remote login that started that session, so one intrusion reads as one story.
- **Findings** with severity, evidence lines, ATT&CK techniques and what to do next.
- **Sources**: every address that set off a rule, with a risk score and the attack stages it reached.
- **Timeline** of every event, with a chart, search and filters.
- **ATT&CK map** of the techniques found.
- **Export** findings as JSON or CSV.
- **Sample attack**: three made-up logs (web server, Linux, Windows) telling one intrusion story, so
  you can try everything straight away. Every public address in it is from the documentation
  ranges (RFC 5737), so none of them is real.

SENTINEL treats every log line as hostile: lines are only ever shown as plain text, the page
blocks all network requests from its scripts (Content-Security-Policy), and CSV exports are
protected against spreadsheet formula injection.

## Files

| File | What it does |
| --- | --- |
| `index.html` | The page |
| `style.css` | Colours, fonts and layout (follows light or dark mode) |
| `engine.js` | Log readers, detection rules and correlation, with no page code |
| `samples.js` | The sample attack logs |
| `app.js` | The page logic |
| `tests/engine.test.js` | Tests for the readers and every rule |
| `favicon.svg` | The Prohori Labs icon |

## Run the tests

You need [Node.js](https://nodejs.org/) 18 or newer. Nothing to install.

```
node tests/engine.test.js
```

## Getting your own logs

- **Linux logins:** `/var/log/auth.log` (Ubuntu, Debian) or `/var/log/secure` (Fedora, CentOS).
  With only journald: `journalctl -u ssh --since yesterday > auth.log`
- **Web server:** `/var/log/nginx/access.log` or `/var/log/apache2/access.log`
- **Windows** (PowerShell as admin):
  `Get-WinEvent -LogName Security -MaxEvents 5000 | Select-Object TimeCreated,Id,MachineName,Message | ConvertTo-Json | Out-File security.json`
  or in Event Viewer: Security, Save All Events As, CSV.

Classic Linux logs don't record a year or time zone. SENTINEL uses the time zone you pick on the
page (your device's by default) and assumes the most recent matching date.

## Built to grow: the event format

Every reader turns a log line into the same event shape. A future SENTINEL collector (a small
program on each server) can send events in this shape as JSON lines, and the same rules will run on
them:

```json
{"ts":"2026-12-20T02:45:01+06:00","host":"web01","source":"linux","action":"login_failure",
 "outcome":"failure","user":"root","srcIp":"198.51.100.23"}
```

Actions: `login_failure`, `login_success`, `invalid_user`, `sudo`, `sudo_denied`, `su`,
`account_created`, `group_add`, `http_request`, `process`, `service_installed`, `log_cleared`,
`other`. Other fields as needed: `method`, `path`, `status`, `ua`, `command`, `runAs`, `target`,
`group`, `eventId`, `logonType`, `service`, `servicePath`, `actor`.

`engine.js` works the same in Node, so a server can `require('./engine.js')` and call
`parseText()` and `analyze()` directly.

## Put it online with GitHub Pages

1. In the `prohorilabs` organization, create a public repository named `sentinel`.
2. Upload every file in this folder, keeping the `tests` folder. Check each name ends in `.js`,
   `.css`, `.html` or `.md` and not `.txt`.
3. In the repository, open **Settings**, then **Pages**. Set Source to **Deploy from a branch**,
   the branch to `main` and the folder to `/ (root)`, then **Save**.
4. After a minute or two it's live at `https://prohorilabs.github.io/sentinel/`.

## Planned for later stages

A small collector program that sends events from servers live, stored history, alerts, Sigma rule
import, and more log types (firewall, DNS, Sysmon).

## Report a problem

Found a bug, a missed attack, or a false alarm? Please email prohorilabs@gmail.com. For a security
problem in SENTINEL itself, email before sharing it publicly.

ATT&CK is a registered trademark of The MITRE Corporation.

## License

MIT. See `LICENSE`.
