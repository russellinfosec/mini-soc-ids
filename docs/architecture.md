# Architecture

## Data flow

```text
Scapy capture ──┐
                ├─> PacketEvent ─> DetectionEngine ─> Alert ─> SQLite ─> Flask dashboard / JSON API
Demo events ────┘                                      ▲
                                                       │
Files ─> SHA-256 baseline + watchdog ──────────────────┘
```

## Detection rules

All thresholds live in `DetectorConfig` (`src/mini_soc/detectors.py`) so they can be tuned without touching rule code.

| Rule | Signal | Default threshold | Severity |
|---|---|---|---|
| Port scan | Distinct destination ports per source → target | 10 ports / 60 s | High |
| Brute force | Repeated connections to a sensitive port (21, 22, 23, 445, 3389, 3306, 5432) | 8 attempts / 60 s | High |
| Traffic spike | Packets from one source | 100 packets / 10 s | Medium |
| File integrity | SHA-256 differs from baseline, or file missing | Any change | Critical |

Each network rule uses a sliding window: events older than the window are pruned before evaluation, so slow activity spread over minutes does not accumulate into a false alert. A 60-second per-source, per-rule cooldown prevents duplicate alerts for one ongoing incident.

## Why these design choices

- **Transport-agnostic engine.** The engine consumes `PacketEvent` objects, not Scapy packets. Live capture, demo mode, and tests all exercise identical rule code.
- **SQLite.** One file, no server, standard-library driver — appropriate for a single-host tool and easy to inspect with any SQLite browser.
- **Evidence on every alert.** Alerts store the facts that triggered them (ports seen, attempt count, expected/actual hash) as JSON, so an analyst can verify the alert without re-running anything.
- **Lazy Scapy import.** Dashboard, demo, FIM, and tests work on machines where packet capture is unavailable or unprivileged.

## Limitations

- Rules are threshold-based, not signature- or ML-based; a slow scan below the thresholds will not alert. That trade-off favours explainable alerts over coverage.
- Live capture sees only traffic visible to the host's interface (no SPAN/mirror port configuration is handled).
- The dashboard has no authentication; bind it to localhost (the default) or put it behind a reverse proxy with auth.
