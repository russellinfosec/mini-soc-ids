"""Behavioural detection rules for network traffic.

The engine is deliberately transport-agnostic: anything that can produce
:class:`PacketEvent` objects (live Scapy capture, demo mode, unit tests)
can feed it. Each rule looks at a sliding time window and fires at most
once per source during a cooldown period, so one noisy host produces one
clear alert instead of hundreds of duplicates.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable

from .alerts import Alert, Severity

# Services where repeated connection attempts commonly mean password
# guessing: FTP, SSH, Telnet, SMB, RDP, MySQL and PostgreSQL.
SENSITIVE_PORTS = {21, 22, 23, 445, 3389, 3306, 5432}


@dataclass(frozen=True)
class PacketEvent:
    """The minimum facts the detectors need about one packet/connection."""

    timestamp: float  # Unix epoch seconds
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str = "TCP"
    size_bytes: int = 0


@dataclass(frozen=True)
class DetectorConfig:
    """Thresholds for the three network rules. Tune these for your network."""

    port_scan_distinct_ports: int = 10
    port_scan_window_seconds: float = 60.0
    brute_force_attempts: int = 8
    brute_force_window_seconds: float = 60.0
    spike_packets: int = 100
    spike_window_seconds: float = 10.0
    alert_cooldown_seconds: float = 60.0
    sensitive_ports: frozenset[int] = field(
        default_factory=lambda: frozenset(SENSITIVE_PORTS)
    )


class DetectionEngine:
    """Stateful rule engine. Feed events with :meth:`process`."""

    def __init__(
        self,
        config: DetectorConfig | None = None,
        on_alert: Callable[[Alert], None] | None = None,
    ) -> None:
        self.config = config or DetectorConfig()
        self.on_alert = on_alert
        self._events_by_source: dict[str, deque[PacketEvent]] = defaultdict(deque)
        self._last_alert_at: dict[tuple[str, str], float] = {}

    # -- public API -------------------------------------------------------

    def process(self, event: PacketEvent) -> list[Alert]:
        """Evaluate one event and return any alerts it triggers."""
        history = self._events_by_source[event.source_ip]
        history.append(event)
        self._prune(history, event.timestamp)

        alerts: list[Alert] = []
        for rule in (self._check_port_scan, self._check_brute_force, self._check_spike):
            alert = rule(event, history)
            if alert is not None:
                alerts.append(alert)
                if self.on_alert is not None:
                    self.on_alert(alert)
        return alerts

    def process_many(self, events: Iterable[PacketEvent]) -> list[Alert]:
        """Evaluate a batch of events (used by demo mode and tests)."""
        alerts: list[Alert] = []
        for event in events:
            alerts.extend(self.process(event))
        return alerts

    # -- helpers ----------------------------------------------------------

    def _prune(self, history: deque[PacketEvent], now: float) -> None:
        longest_window = max(
            self.config.port_scan_window_seconds,
            self.config.brute_force_window_seconds,
            self.config.spike_window_seconds,
        )
        while history and history[0].timestamp < now - longest_window:
            history.popleft()

    def _in_window(
        self, history: deque[PacketEvent], now: float, window: float
    ) -> list[PacketEvent]:
        return [event for event in history if event.timestamp >= now - window]

    def _cooldown_allows(self, category: str, source_ip: str, now: float) -> bool:
        last = self._last_alert_at.get((category, source_ip))
        if last is not None and now - last < self.config.alert_cooldown_seconds:
            return False
        self._last_alert_at[(category, source_ip)] = now
        return True

    @staticmethod
    def _alert_time(timestamp: float) -> datetime:
        return datetime.fromtimestamp(timestamp, tz=timezone.utc)

    # -- rules --------------------------------------------------------------

    def _check_port_scan(
        self, event: PacketEvent, history: deque[PacketEvent]
    ) -> Alert | None:
        cfg = self.config
        recent = self._in_window(history, event.timestamp, cfg.port_scan_window_seconds)
        # A scan touches many *different* ports, usually on one target.
        ports_by_target: dict[str, set[int]] = defaultdict(set)
        for item in recent:
            ports_by_target[item.destination_ip].add(item.destination_port)

        for target, ports in ports_by_target.items():
            if len(ports) < cfg.port_scan_distinct_ports:
                continue
            if not self._cooldown_allows("port_scan", event.source_ip, event.timestamp):
                return None
            return Alert(
                category="port_scan",
                title="Possible port scan detected",
                description=(
                    f"{event.source_ip} contacted {len(ports)} different ports on "
                    f"{target} within {int(cfg.port_scan_window_seconds)} seconds. "
                    "That pattern is typical of service discovery before an attack."
                ),
                severity=Severity.HIGH,
                source_ip=event.source_ip,
                evidence={
                    "target_ip": target,
                    "distinct_ports": sorted(ports),
                    "window_seconds": cfg.port_scan_window_seconds,
                },
                created_at=self._alert_time(event.timestamp),
            )
        return None

    def _check_brute_force(
        self, event: PacketEvent, history: deque[PacketEvent]
    ) -> Alert | None:
        cfg = self.config
        if event.destination_port not in cfg.sensitive_ports:
            return None
        recent = self._in_window(history, event.timestamp, cfg.brute_force_window_seconds)
        attempts = [
            item
            for item in recent
            if item.destination_ip == event.destination_ip
            and item.destination_port == event.destination_port
        ]
        if len(attempts) < cfg.brute_force_attempts:
            return None
        if not self._cooldown_allows("brute_force", event.source_ip, event.timestamp):
            return None
        return Alert(
            category="brute_force",
            title="Repeated connection attempts to a sensitive service",
            description=(
                f"{event.source_ip} made {len(attempts)} connection attempts to "
                f"{event.destination_ip}:{event.destination_port} within "
                f"{int(cfg.brute_force_window_seconds)} seconds. Repeated attempts "
                "against login services can indicate password guessing."
            ),
            severity=Severity.HIGH,
            source_ip=event.source_ip,
            evidence={
                "target_ip": event.destination_ip,
                "target_port": event.destination_port,
                "attempts": len(attempts),
                "window_seconds": cfg.brute_force_window_seconds,
            },
            created_at=self._alert_time(event.timestamp),
        )

    def _check_spike(
        self, event: PacketEvent, history: deque[PacketEvent]
    ) -> Alert | None:
        cfg = self.config
        recent = self._in_window(history, event.timestamp, cfg.spike_window_seconds)
        if len(recent) < cfg.spike_packets:
            return None
        if not self._cooldown_allows("traffic_spike", event.source_ip, event.timestamp):
            return None
        total_bytes = sum(item.size_bytes for item in recent)
        return Alert(
            category="traffic_spike",
            title="Unusual traffic spike from one host",
            description=(
                f"{event.source_ip} sent {len(recent)} packets "
                f"({total_bytes} bytes) within {int(cfg.spike_window_seconds)} "
                "seconds, well above the configured baseline for a single host."
            ),
            severity=Severity.MEDIUM,
            source_ip=event.source_ip,
            evidence={
                "packets": len(recent),
                "bytes": total_bytes,
                "window_seconds": cfg.spike_window_seconds,
            },
            created_at=self._alert_time(event.timestamp),
        )
