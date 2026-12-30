# Mini SOC / Network Intrusion Detection System

A small, working Security Operations Centre (SOC) in Python: it watches network traffic and important files, raises severity-rated alerts, stores them in SQLite, and shows them on a Flask dashboard — with a safe demo mode so anyone can see it work without generating real attacks.

## Why I built it

Most attacks are preceded by noisy behaviour: a host probing many ports, repeated login attempts against SSH or RDP, a sudden burst of traffic, or a quiet change to a configuration file. A SOC analyst's job is to spot those patterns early. I built this project to understand, end to end, how detection actually works — packet capture, behavioural rules, alert storage, file integrity monitoring, and presenting alerts so a human can act on them — while studying networking (CCNA) and preparing for a first cybersecurity role.

This is a learning project built with AI assistance and verified with automated tests and demo mode. It is not a replacement for production tools such as Snort, Suricata, or a SIEM.

## Features

- **Packet capture and analysis with Scapy** — live capture converts TCP/UDP packets into events for the detection engine.
- **Port scan detection** — alerts when one source contacts 10+ distinct ports on a target within 60 seconds.
- **Brute-force / repeated connection detection** — alerts on 8+ connection attempts within 60 seconds to sensitive services (FTP, SSH, Telnet, SMB, RDP, MySQL, PostgreSQL).
- **Traffic spike detection** — alerts when one host sends 100+ packets within 10 seconds.
- **Alert cooldowns** — each rule fires at most once per source per minute, so one noisy host produces one clear alert instead of a flood.
- **File Integrity Monitor (FIM)** — SHA-256 baselines via `hashlib`, change/missing-file alerts, and live watching with `watchdog`.
- **SQLite alert storage** — timestamp, severity, source IP, category, description, and JSON evidence for every alert.
- **Flask dashboard** — severity counts, recent alerts, monitored files, plus `/api/alerts` and `/api/stats` JSON endpoints.
- **Safe demo mode** — synthetic events using RFC 5737 documentation IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). No real traffic, no attacks, works offline.
- **19 pytest unit tests** covering every detection rule, the database, FIM, demo mode, dashboard, and Scapy packet parsing.

## Architecture / how it works

```text
  Live capture (Scapy) ──┐
                         ├──> PacketEvent ──> DetectionEngine ──> Alert ──> SQLite ──> Flask dashboard
  Demo mode (synthetic) ─┘        (sliding-window rules)              ▲
                                                                      │
  Monitored files ──> SHA-256 baseline / watchdog ────────────────────┘
```

The detection engine is transport-agnostic: anything that can produce a `PacketEvent` (live capture, demo mode, unit tests) can feed it. Each rule looks at a sliding time window per source IP. See [docs/architecture.md](docs/architecture.md) for the full breakdown.

| Component | File | Responsibility |
|---|---|---|
| Detection rules | `src/mini_soc/detectors.py` | Port scan, brute-force, and spike rules with thresholds and cooldowns |
| Packet capture | `src/mini_soc/capture.py` | Scapy sniffing and packet → event conversion |
| File integrity | `src/mini_soc/fim.py` | SHA-256 baselines, change checks, watchdog live watching |
| Storage | `src/mini_soc/database.py` | SQLite alerts and monitored-file baselines |
| Dashboard | `src/mini_soc/dashboard.py` | Flask UI and JSON API |
| Demo mode | `src/mini_soc/demo.py` | Safe synthetic events through the real engine |
| CLI | `src/mini_soc/cli.py` | `demo`, `dashboard`, `monitor`, and `fim` commands |

## Tech stack

Python 3.10+, Scapy, Flask, watchdog, SQLite (standard library), pytest.

## Screenshots

Dashboard preview generated from an actual demo-mode run (the same alerts the Flask dashboard serves; regenerate it any time with `python scripts/generate_dashboard_preview.py`):

![Mini SOC IDS dashboard preview](docs/images/dashboard-preview.svg)

## Installation

```bash
git clone https://github.com/russellinfosec/mini-soc-ids.git
cd mini-soc-ids
python -m venv .venv
```

Activate the virtual environment:

- Windows (PowerShell): `.venv\Scripts\Activate.ps1`
- macOS / Linux: `source .venv/bin/activate`

Then install the project:

```bash
pip install -r requirements.txt
pip install -e .
```

## How to run it

### 1. Demo mode (start here — completely safe)

```bash
mini-soc demo --reset
```

This generates four alerts through the real detection engine: a port scan, repeated SSH connection attempts, a traffic spike, and a monitored-file change. No packets are sent anywhere.

### 2. Dashboard

```bash
mini-soc dashboard
```

Open <http://127.0.0.1:5000> to see severity counts, recent alerts, and monitored files. JSON is available at `/api/alerts` and `/api/stats`.

### 3. File integrity monitoring

```bash
mini-soc fim baseline path/to/important.conf
mini-soc fim check
mini-soc fim watch path/to/important.conf
```

`baseline` records the trusted SHA-256 hash, `check` compares files against their baselines, and `watch` uses watchdog to alert as soon as a baselined file changes or disappears.

### 4. Live packet capture

```bash
mini-soc monitor
```

Live capture usually needs elevated privileges (run as Administrator on Windows, `sudo` on Linux/macOS) and, on Windows, [Npcap](https://npcap.com/). Only capture traffic on networks you own or are authorised to monitor. Press Ctrl+C to stop, then open the dashboard to review alerts.

> If the `mini-soc` command is not on your PATH, use `python -m mini_soc` with the same arguments, e.g. `python -m mini_soc demo --reset`.

## Example output

```text
$ mini-soc demo --reset
Demo complete: 4 alert(s) generated and stored in data/mini_soc.db
  [HIGH] Possible port scan detected (source: 203.0.113.66)
  [HIGH] Repeated connection attempts to a sensitive service (source: 203.0.113.99)
  [MEDIUM] Unusual traffic spike from one host (source: 198.51.100.77)
  [CRITICAL] Monitored file changed (source: local)
Next: mini-soc dashboard   then open http://127.0.0.1:5000
```

Example stored alert (from `/api/alerts`):

```json
{
  "category": "port_scan",
  "title": "Possible port scan detected",
  "description": "203.0.113.66 contacted 10 different ports on 192.0.2.50 within 60 seconds. That pattern is typical of service discovery before an attack.",
  "severity": "high",
  "source_ip": "203.0.113.66",
  "evidence": {
    "target_ip": "192.0.2.50",
    "distinct_ports": [21, 22, 23, 25, 53, 80, 110, 135, 139, 443],
    "window_seconds": 60
  }
}
```

## Running the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

All 19 tests pass. They cover each rule's threshold and window behaviour, cooldown deduplication, SQLite storage, FIM modification/missing detection, demo-mode seeding, dashboard/API rendering, and Scapy packet parsing.

## What I learned / key concepts

- How behavioural detection works: sliding time windows, distinct-port counting, and why cooldowns matter for alert quality.
- Why repeated connections to login services (SSH, RDP, SMB) are a stronger brute-force signal than raw packet counts.
- How SHA-256 file integrity monitoring detects tampering, and why the baseline must be trusted before it is recorded.
- How Scapy represents packets in layers (IP → TCP/UDP) and how to extract only the fields a detector needs.
- Designing a small system with clean boundaries: capture, detection, storage, and presentation can each be tested independently.
- Writing tests that prove a security tool does what it claims — including that normal traffic raises *no* alerts.

## Future improvements

- DNS tunnelling and beaconing (regular-interval connection) detection rules.
- Alert acknowledgement workflow and filtering by category/source in the dashboard.
- Email or webhook notifications for critical alerts.
- Reading saved `.pcap` files for offline analysis.
- Per-host baselines so spike thresholds adapt to normal behaviour.

## Safety / legal disclaimer

Use this tool only on systems and networks you own or have explicit written permission to monitor. Packet capture can expose sensitive data and may be restricted by law or policy on networks you do not control. Demo mode is safe anywhere: it generates synthetic events locally and sends no network traffic. Alert databases and packet captures are excluded from version control via `.gitignore` — keep them that way.

## License

[MIT](LICENSE)
