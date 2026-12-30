"""Tests for SQLite alert storage and file integrity monitoring."""

from mini_soc.alerts import Alert, Severity
from mini_soc.database import AlertStore
from mini_soc.fim import FileIntegrityMonitor, hash_file


def make_alert(severity=Severity.HIGH, source="203.0.113.10"):
    return Alert(
        category="port_scan",
        title="Possible port scan detected",
        description="Test alert",
        severity=severity,
        source_ip=source,
        evidence={"distinct_ports": [22, 80]},
    )


def test_alert_round_trip_and_counts():
    store = AlertStore(":memory:")
    store.add_alert(make_alert())
    store.add_alert(make_alert(severity=Severity.MEDIUM, source="198.51.100.5"))

    recent = store.recent_alerts()
    assert len(recent) == 2
    assert recent[0]["source_ip"] == "198.51.100.5"  # newest first
    assert recent[1]["evidence"] == {"distinct_ports": [22, 80]}
    assert store.severity_counts() == {
        "low": 0,
        "medium": 1,
        "high": 1,
        "critical": 0,
    }
    assert store.total_alerts() == 2
    assert len(store.recent_alerts(severity="high")) == 1


def test_hash_file_is_stable_and_content_sensitive(tmp_path):
    target = tmp_path / "config.txt"
    target.write_text("setting = 1\n", encoding="utf-8")
    first = hash_file(target)
    assert first == hash_file(target)
    assert len(first) == 64  # SHA-256 hex digest
    target.write_text("setting = 2\n", encoding="utf-8")
    assert hash_file(target) != first


def test_fim_detects_modification(tmp_path):
    store = AlertStore(":memory:")
    target = tmp_path / "important.conf"
    target.write_text("trusted\n", encoding="utf-8")

    monitor = FileIntegrityMonitor(store)
    monitor.baseline([target])
    assert monitor.check() == []
    assert store.monitored_files()[0]["status"] == "ok"

    target.write_text("tampered\n", encoding="utf-8")
    alerts = monitor.check()
    assert len(alerts) == 1
    assert alerts[0].category == "file_integrity"
    assert alerts[0].severity is Severity.CRITICAL
    assert store.monitored_files()[0]["status"] == "modified"
    # The alert was persisted alongside network alerts.
    assert store.total_alerts() == 1


def test_fim_detects_missing_file(tmp_path):
    store = AlertStore(":memory:")
    target = tmp_path / "gone.conf"
    target.write_text("here\n", encoding="utf-8")
    monitor = FileIntegrityMonitor(store)
    monitor.baseline([target])
    target.unlink()

    alerts = monitor.check()
    assert len(alerts) == 1
    assert "missing" in alerts[0].title.lower()
    assert store.monitored_files()[0]["status"] == "missing"
