"""Live packet capture with Scapy.

Scapy is imported lazily so the detectors, dashboard, demo mode and unit
tests all work on machines where packet capture is unavailable. Live
capture normally needs elevated privileges (and Npcap on Windows) and
should only be run on networks you own or are authorised to monitor.
"""

from __future__ import annotations

from typing import Any

from .database import AlertStore
from .detectors import DetectionEngine, PacketEvent


def packet_to_event(packet: Any) -> PacketEvent | None:
    """Convert a Scapy packet into a :class:`PacketEvent`, or ``None``.

    Only IP packets carrying TCP or UDP are useful to the current rules,
    so everything else is ignored rather than treated as an error.
    """
    from scapy.layers.inet import IP, TCP, UDP

    if not packet.haslayer(IP):
        return None
    ip_layer = packet[IP]
    if packet.haslayer(TCP):
        transport, protocol = packet[TCP], "TCP"
    elif packet.haslayer(UDP):
        transport, protocol = packet[UDP], "UDP"
    else:
        return None

    return PacketEvent(
        timestamp=float(packet.time),
        source_ip=str(ip_layer.src),
        destination_ip=str(ip_layer.dst),
        destination_port=int(transport.dport),
        protocol=protocol,
        size_bytes=len(packet),
    )


def capture_live(
    store: AlertStore,
    interface: str | None = None,
    packet_count: int = 0,
) -> int:
    """Capture packets and run them through the detection engine.

    ``packet_count=0`` means capture until interrupted with Ctrl+C.
    Returns the number of alerts raised.
    """
    from scapy.all import sniff

    engine = DetectionEngine(on_alert=store.add_alert)
    alerts_raised = 0

    def handle(packet: Any) -> None:
        nonlocal alerts_raised
        event = packet_to_event(packet)
        if event is None:
            return
        for alert in engine.process(event):
            alerts_raised += 1
            print(f"[{alert.severity.value.upper()}] {alert.title} — {alert.description}")

    print("Capturing packets. Press Ctrl+C to stop.")
    sniff(iface=interface, prn=handle, store=False, count=packet_count)
    return alerts_raised
