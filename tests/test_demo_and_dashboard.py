"""End-to-end tests: demo mode seeds alerts, the dashboard shows them."""

from mini_soc.dashboard import create_app
from mini_soc.database import AlertStore
from mini_soc.demo import seed_demo


def test_demo_generates_one_alert_per_rule(tmp_path):
    store = AlertStore(tmp_path / "demo.db")
    alerts = seed_demo(store, data_dir=tmp_path, reset=True)
    categories = sorted(alert.category for alert in alerts)
    assert categories == [
        "brute_force",
        "file_integrity",
        "port_scan",
        "traffic_spike",
    ]
    assert store.total_alerts() == 4
    files = store.monitored_files()
    assert len(files) == 1
    assert files[0]["status"] == "modified"


def test_demo_reset_clears_previous_alerts(tmp_path):
    store = AlertStore(tmp_path / "demo.db")
    seed_demo(store, data_dir=tmp_path, reset=True)
    seed_demo(store, data_dir=tmp_path, reset=True)
    assert store.total_alerts() == 4  # not 8


def test_dashboard_and_api_render_demo_data(tmp_path):
    db_path = tmp_path / "demo.db"
    store = AlertStore(db_path)
    seed_demo(store, data_dir=tmp_path, reset=True)

    client = create_app(db_path).test_client()

    page = client.get("/")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "Mini SOC IDS" in body
    assert "Possible port scan detected" in body
    assert "203.0.113.66" in body
    assert "Monitored files" in body

    stats = client.get("/api/stats").get_json()
    assert stats["total_alerts"] == 4
    assert stats["severity_counts"]["critical"] == 1
    assert stats["severity_counts"]["high"] == 2

    alerts = client.get("/api/alerts?severity=high").get_json()
    assert len(alerts) == 2
    assert all(alert["severity"] == "high" for alert in alerts)

    assert client.get("/healthz").get_json() == {"status": "ok"}
