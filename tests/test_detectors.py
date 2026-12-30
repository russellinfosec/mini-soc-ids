"""Unit tests for the three network detection rules."""

from mini_soc.detectors import DetectionEngine, PacketEvent

BASE = 1_700_000_000.0


def event(offset, source="203.0.113.10", target="192.0.2.50", port=443, size=100):
    return PacketEvent(BASE + offset, source, target, port, "TCP", size)


def test_normal_traffic_raises_no_alerts():
    engine = DetectionEngine()
    alerts = engine.process_many([event(i * 5, port=443) for i in range(5)])
    assert alerts == []


def test_port_scan_detected_at_threshold():
    engine = DetectionEngine()
    alerts = engine.process_many([event(i * 0.5, port=1000 + i) for i in range(10)])
    assert [a.category for a in alerts] == ["port_scan"]
    assert alerts[0].severity.value == "high"
    assert alerts[0].source_ip == "203.0.113.10"
    assert len(alerts[0].evidence["distinct_ports"]) == 10


def test_port_scan_below_threshold_is_quiet():
    engine = DetectionEngine()
    assert engine.process_many([event(i, port=2000 + i) for i in range(9)]) == []


def test_repeated_ports_are_not_a_scan():
    engine = DetectionEngine()
    # Same port 30 times over 3 minutes: no scan, no brute force (443 is
    # not a sensitive login service), no spike (spread out in time).
    assert engine.process_many([event(i * 6, port=443) for i in range(30)]) == []


def test_brute_force_detected_on_ssh():
    engine = DetectionEngine()
    alerts = engine.process_many([event(i * 2, port=22) for i in range(8)])
    assert [a.category for a in alerts] == ["brute_force"]
    assert alerts[0].evidence["attempts"] == 8
    assert alerts[0].evidence["target_port"] == 22


def test_brute_force_ignores_non_sensitive_ports():
    engine = DetectionEngine()
    assert engine.process_many([event(i * 2, port=8080) for i in range(20)]) == []


def test_traffic_spike_detected():
    engine = DetectionEngine()
    alerts = engine.process_many(
        [event(i * 0.05, port=8080, size=1400) for i in range(100)]
    )
    assert [a.category for a in alerts] == ["traffic_spike"]
    assert alerts[0].severity.value == "medium"
    assert alerts[0].evidence["packets"] == 100


def test_cooldown_prevents_duplicate_alerts():
    engine = DetectionEngine()
    alerts = engine.process_many([event(i * 0.2, port=3000 + i) for i in range(25)])
    assert [a.category for a in alerts].count("port_scan") == 1


def test_old_events_fall_out_of_the_window():
    engine = DetectionEngine()
    # 10 distinct ports, but spread over 10 minutes: outside the 60s window.
    assert engine.process_many([event(i * 60, port=4000 + i) for i in range(10)]) == []
