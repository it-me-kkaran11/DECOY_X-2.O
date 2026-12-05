# DECOY-X 2.0

**Active cyber-deception platform.** Decoys lure attackers into a sealed, disposable container, every move is recorded and scored with an explainable rule engine, attackers are automatically profiled and enriched with threat intel, alerts stream to your SIEM and chat tools, and firewall-block recommendations are generated for a human to review. Nothing here ever changes a firewall by itself — a human always approves containment.

[![tests](https://img.shields.io/badge/tests-37%20passing-4fd1a1)](#testing) [![python](https://img.shields.io/badge/python-3.12-4fa8d8)](Dockerfile) [![license](https://img.shields.io/badge/license-MIT-8196ab)](LICENSE) [![deps](https://img.shields.io/badge/runtime%20deps-2-7c5cff)](requirements.txt)

## Problem statement

Perimeter tools (firewalls, WAFs, EDR) tell you an attack was *blocked*. They almost never tell you who the attacker is, what they were after, or how skilled they are — because a blocked attacker stops talking to you. Security teams are left triaging alerts with no attacker-side signal, and classic honeypots that do exist are usually static, easy to fingerprint (hostnames like `honeypot-01`, hypervisor artifacts in `/proc`), and bolt on little more than a packet log.

**DECOY-X turns the attacker's own actions into intelligence.** It serves a decoy that is *let in*, not blocked — a believable fake server with a fake admin portal, fake database, and a simulated shell — and watches everything that happens inside it: commands typed, credentials tried, files touched. That data feeds an explainable scoring engine, an automated skill profiler, and a dashboard built for a SOC analyst to triage in seconds.

## Why DECOY-X

| | |
|---|---|
| **Deceives, not just detects** | Realistic per-seed machine identity (real vendor hardware strings, MAC prefixes, live-looking `auth.log`/`syslog`) so the decoy survives a casual look before an attacker commits |
| **Explainable, not a black box** | Every score is a sum of named factors (`+30 SQL injection pattern`, `+20 bad AbuseIPDB reputation`); every profile label lists its evidence |
| **Human-in-the-loop containment** | The system recommends `ufw`/`iptables` rules; it never applies them — an admin reviews and approves, with a full audit trail |
| **Self-contained and auditable** | Two runtime dependencies (Flask, Flask-SocketIO); every browser asset — Chart.js, Socket.IO — is vendored under `/static`, so the console runs under a strict same-origin Content-Security-Policy with no CDN trust and no internet dependency |
| **Tested, not just demoed** | 37 automated tests cover detection, scoring, profiling, RBAC, CSRF, intel caching, SIEM/ChatOps payloads and the lifecycle/rebuild path |

## Architecture

```mermaid
flowchart LR
 subgraph Internet["Attacker"]
   ATT[Attacker traffic]
 end
 subgraph Exposed["exposed network — attacker-reachable"]
   DECOY["decoy container\nfake admin portal · fake DB\nsimulated shell · bait files\nread-only · no privileges · cap_drop ALL"]
 end
 subgraph Internal["deception_net — internal only"]
   MON["monitor (Flask + Socket.IO)\ndetection → scoring → profiling\nintel cache · audit log · SQLite"]
 end
 DASH["Analyst / Admin browser\nlive dashboard, Chart.js"]
 SIEM["SIEM (CEF/syslog, webhook)"]
 CHAT["Slack / Teams"]
 INTEL["AbuseIPDB · VirusTotal · Shodan"]

 ATT -->|HTTP :8080| DECOY
 DECOY -->|POST /api/ingest\nevent only, one-way| MON
 MON -->|recommend only, never applies| ADMIN[Admin reviews block rule]
 MON --> SIEM
 MON --> CHAT
 MON <-. enrich IP .-> INTEL
 MON <-->|Socket.IO, authenticated| DASH
```

The decoy and the monitor sit on **separate Docker networks**: the decoy can only reach the monitor's ingest endpoint, and the monitor is never exposed to attacker traffic. The decoy container runs read-only, non-root, with every Linux capability dropped and a PID/memory ceiling — if an attacker breaks out of the simulated shell, there is nothing privileged to break into.

## Quick start
```
pip install -r requirements.txt
python run.py          # prints a first-run admin password, or set ADMIN_PASSWORD
                        # open http://127.0.0.1:5000, sign in, pick a demo scenario, click "Run safe demo"
pytest                  # 37 tests
```
Docker: `cp .env.example .env`, edit secrets, `docker compose up --build`. Decoy on :8080 (`/admin`, `/db`, `/files/`, `/api/v1/status`, `POST /terminal`).

## What is in 2.0
| Area | Feature | Where |
|---|---|---|
| Stealth | Per-seed fake machine: hostname, vendor hardware (Dell/HPE/Supermicro), real-vendor MAC prefixes, kernel, CPU/RAM, uptime in weeks, nginx banner. No hypervisor/container strings in any output (tested). `systemd-detect-virt` says `none`, no `.dockerenv`, `/proc/1/cgroup` clean. | `decoys/fakehost.py` |
| Stealth | Background noise: live-looking `auth.log` and `syslog` (SSH logins, cron, sudo, systemd), changing `ss`/`netstat` peers, growing `/proc/net/dev` counters, load average, free memory. | same |
| Lifecycle | Burn & rebuild: manual, on block approval, or when a session goes idle. Fresh seed gives a new machine identity and new bait files and canary IDs; optional IP pool gives a new address. | `app/lifecycle.py` |
| Adaptive | Unknown shell commands are answered by an LLM via the monitor (decoy has no internet). Attacker text is passed as untrusted data, output is plain text, rate-limited and cached. | `app/adaptive.py` |
| SIEM | CEF over syslog (UDP) and HMAC-signed JSON webhook, every event. | `app/integrations.py` |
| ChatOps | Slack Block Kit alerts with Approve / Reject / Burn buttons (signature verified, user allow-list). Teams adaptive card with a link to the console. | same |
| Identity | Honey users: decoy logins using them raise a critical alert; `POST /api/ingest/ad` takes Windows/AD events (4625, 4624, 4768, 4769, 4776) for real domains. | `app/admin.py` |
| Intel | AbuseIPDB, VirusTotal, Shodan enrichment (public IPs only, cached 24h). Bad reputation adds a named score factor. | `app/intel.py` |
| Profiling | Automated Bot / Script Kiddie / Targeted Human Operator, with the evidence listed. | `app/profiling.py` |
| Tokens | Self-service web beacon, fake API key, Word doc, PDF. Callbacks record IP and user-agent. | `app/canary_tokens.py` |
| RBAC | `analyst` read-only, `admin` deploys/reviews/rebuilds. Sessions, lockout after 5 failures, CSRF header, authenticated live stream. | `app/auth.py` |
| **Dashboard** | **Live "attack wavelength" oscilloscope (score amplitude per event), events-per-minute and severity-mix charts, attacker-profile-mix and top-sources charts — all Chart.js, all fed by real aggregated data, no mock numbers.** | `app/metrics.py`, `app/static/js/dashboard.js` |

## Dashboard and metrics
`GET /api/metrics` aggregates the same SQLite events table the incident view reads, into four shapes the dashboard charts consume directly:
- `wave` — the last 120 events' timestamp/score/severity, drawn as a live oscilloscope line (this is the literal "wavelength" view — amplitude is score, colour is severity).
- `timeseries` — events and average score per minute, for the events-per-minute line chart.
- `profiles` — every distinct attacker source run back through `app/profiling.py` and bucketed by label, for the profile-mix bar chart.
- `funnel` — how many distinct sources ever reached each severity tier, for the severity doughnut.

All chart code lives in `app/static/js/dashboard.js` and ships with Chart.js vendored at `app/static/vendor/` (built from the official npm package, not hand-written) — the dashboard needs zero internet access and runs under the strict `Content-Security-Policy` set in `app/__init__.py`.

## Demo (about 3 minutes)
1. Sign in as admin, run **Demo: automated bot**. Open the incident: profile says bot, intel card shows sample data, the wavelength spikes.
2. Run **Demo: human operator** (about 60 s). Watch the honey user hit go critical, then the canary file. Click the last event and use **Replay session**.
3. Approve the block recommendation. Note the audit trail names you, and the fleet tab shows the decoy was burned and rebuilt.
4. Sign in as an analyst (create one via `POST /api/users`): approve buttons are gone and the API returns 403.
5. Canary tokens tab: create a web beacon, open its URL from another device, see the hit with IP and user-agent.

## Security measures
- Same-origin, no-CDN **Content-Security-Policy**; `X-Frame-Options: DENY`; `X-Content-Type-Options: nosniff`; `Referrer-Policy: no-referrer`; locked-down `Permissions-Policy`.
- Session cookies are `HttpOnly` + `SameSite=Lax`, with `SESSION_COOKIE_SECURE` to flip on once the console is behind HTTPS.
- CSRF header required on every state-changing request; constant-time password check with a dummy hash to avoid user-enumeration timing; login lockout after 5 failed attempts in 5 minutes.
- RBAC enforced server-side on every route, not just hidden in the UI.
- The decoy container: read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, PID and memory limits, no Docker socket, no host mounts — isolated on its own Docker network from the monitor.
- Burn & rebuild backend shells out to the `docker` CLI with argv lists only (never a shell string), with identifiers validated before use.

## Testing
`pytest` runs 37 tests covering: event normalisation and scoring (`test_detection.py`), RBAC/CSRF/session flow (`test_rbac_and_flow.py`), profiling and intel caching (`test_profiling_intel.py`), SIEM/ChatOps/lifecycle payloads (`test_ops.py`), and the dashboard's metrics aggregation (`test_metrics.py`). A GitHub Actions workflow (`.github/workflows/tests.yml`) runs the suite on every push and pull request.

## Turning integrations on
Set the variables in `.env.example`. Slack: create an app with an incoming webhook, set the interactivity Request URL to `https://<your-host>/integrations/slack/actions`, and put your Slack user ID in `SLACK_ALLOWED_USERS`. Docker rebuilds: set `LIFECYCLE_BACKEND=docker` and run the monitor on the host (`python run.py`) with the docker CLI available; do not mount the docker socket into a container.

## Roadmap
- Persist events to Postgres/Timescale for multi-decoy fleets beyond what SQLite comfortably handles.
- Pluggable decoy templates (Windows RDP, IoT/embedded web UI) alongside the current Linux web-server decoy.
- A scored, exportable incident report (PDF) per attacker session for handoff to IR.

## Honest limits
- **Stealth covers what the simulated shell and HTTP server show.** It is not a real OS, so a determined attacker can still find tells (response timing, shallow filesystem, unimplemented commands). Windows-registry masking does not apply: decoys here are Linux, and the Linux equivalents (DMI, cgroups, virt detection) are handled.
- **Containment:** the decoy joins an `exposed` network to publish port 8080, so also block its outbound traffic at the host firewall.
- **New IP on rebuild** only happens if you supply `DECOY_IP_POOL`; otherwise Docker decides.
- **Word and PDF tokens** may be blocked by Protected View or a reader prompt. Web beacon and API-key tokens are the reliable ones. The Teams card links back to the console (Teams incoming webhooks cannot run buttons).
- **Profiling thresholds** are heuristics from timing and technique counts; treat labels as a triage hint, not attribution.
- **Third-party calls** (AbuseIPDB, VirusTotal, Shodan, Slack, Anthropic) and Docker rebuilds are tested only with stand-ins here, not against the live services.
- SQLite is fine at demo/single-fleet scale; see Roadmap for the production data-store path.
