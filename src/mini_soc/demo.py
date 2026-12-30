"""Safe demo mode: synthetic events, no real attacks, no network traffic.

Demo events use the RFC 5737 documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which are reserved for
examples and never routed on the public internet. The same detection
engine and database used for live capture process them, so what the
dashboard shows in demo mode is what it would show for real alerts.
"""

from __future__ import annotations

import time
from pathlib import Path

from .alerts import Alert
from .database import AlertStore
from .detectors import DetectionEngine, PacketEvent
from .fim import FileIntegrityMonitor

DEMO_FILE_NAME = "demo-monitored-config.txt"


def demo_events(now: float | None = None) -> list[PacketEvent]:
    """Build the synthetic traffic pattern used by demo mode."""
    start = now if now is not None else time.time()
    events: list[PacketEvent] = []

    # 1) Ordinary browsing-like traffic: a handful of HTTPS connections.
    for index in range(5):
        events.append(
            PacketEvent(start + index, "192.0.2.10", "198.51.100.20", 443, "TCP", 850)
        )

    # 2) Port scan: one host touching 14 different ports on one target.
    scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 993, 3306, 3389]
    for index, port in enumerate(scan_ports):
        events.append(
            PacketEvent(start + 10 + index * 0.4, "203.0.113.66", "192.0.2.50", port, "TCP", 60)
        )

    # 3) Brute-force style pattern: repeated SSH connection attempts.
    for index in range(10):
        events.append(
            PacketEvent(start + 30 + index * 1.5, "203.0.113.99", "192.0.2.50", 22, "TCP", 120)
        )

    # 4) Traffic spike: a burst of packets from a single host.
    for index in range(120):
        events.append(
            PacketEvent(
                start + 55 + index * 0.05, "198.51.100.77", "192.0.2.50", 8080, "TCP", 1_400
            )
        )

    return sorted(events, key=lambda event: event.timestamp)


def seed_demo(store: AlertStore, data_dir: str | Path, reset: bool = False) -> list[Alert]:
    """Populate the database with demo alerts, including a FIM change."""
    if reset:
        store.clear_alerts()
        store.clear_monitored_files()

    data_path = Path(data_dir)
    data_path.mkdir(parents=True, exist_ok=True)
    demo_file = data_path / DEMO_FILE_NAME
    demo_file.write_text(
        "# Demo monitored configuration\nadmin_login_enabled = false\n",
        encoding="utf-8",
    )

    monitor = FileIntegrityMonitor(store)
    monitor.baseline([demo_file])

    engine = DetectionEngine(on_alert=store.add_alert)
    alerts = engine.process_many(demo_events())

    # Simulate an unauthorised-looking edit so the FIM rule fires too.
    with demo_file.open("a", encoding="utf-8") as handle:
        handle.write("admin_login_enabled = true  # changed after baseline\n")
    alerts.extend(monitor.check())
    return alerts
