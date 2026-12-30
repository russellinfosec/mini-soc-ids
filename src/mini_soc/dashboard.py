"""Flask dashboard: severity counts, recent alerts, monitored files."""

from __future__ import annotations

from pathlib import Path

from flask import Flask, jsonify, request

from .database import AlertStore

PAGE = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Mini SOC IDS Dashboard</title>
  <style>
    body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 1100px;
           padding: 0 1rem; background: #0f172a; color: #e2e8f0; }
    h1 { margin-bottom: .25rem; } .sub { color: #94a3b8; margin-top: 0; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
             gap: 1rem; margin: 1.5rem 0; }
    .card { background: #1e293b; border-radius: 12px; padding: 1rem; }
    .card .n { font-size: 2rem; font-weight: 700; }
    .critical { color: #f87171; } .high { color: #fb923c; }
    .medium { color: #facc15; } .low { color: #38bdf8; }
    table { width: 100%; border-collapse: collapse; background: #1e293b;
            border-radius: 12px; overflow: hidden; margin-bottom: 2rem; }
    th, td { text-align: left; padding: .65rem .8rem; vertical-align: top;
             border-bottom: 1px solid #334155; font-size: .92rem; }
    th { color: #94a3b8; text-transform: uppercase; font-size: .75rem; }
    .badge { font-weight: 700; text-transform: uppercase; font-size: .75rem; }
    code { color: #a5b4fc; word-break: break-all; }
  </style>
</head>
<body>
  <h1>Mini SOC IDS</h1>
  <p class="sub">{{ total }} alert(s) recorded. Refresh to see new events.</p>

  <section class="cards">
    {% for level in ["critical", "high", "medium", "low"] %}
    <div class="card"><div class="n {{ level }}">{{ counts[level] }}</div>
      <div>{{ level|capitalize }} severity</div></div>
    {% endfor %}
  </section>

  <h2>Recent alerts</h2>
  {% if alerts %}
  <table>
    <tr><th>Time (UTC)</th><th>Severity</th><th>Source</th><th>Alert</th></tr>
    {% for alert in alerts %}
    <tr>
      <td>{{ alert.created_at }}</td>
      <td class="badge {{ alert.severity }}">{{ alert.severity }}</td>
      <td><code>{{ alert.source_ip }}</code></td>
      <td><strong>{{ alert.title }}</strong><br>{{ alert.description }}</td>
    </tr>
    {% endfor %}
  </table>
  {% else %}
  <p>No alerts yet. Run demo mode or start live capture.</p>
  {% endif %}

  <h2>Monitored files</h2>
  {% if files %}
  <table>
    <tr><th>Path</th><th>Status</th><th>SHA-256 baseline</th><th>Last checked</th></tr>
    {% for file in files %}
    <tr><td><code>{{ file.path }}</code></td><td>{{ file.status }}</td>
        <td><code>{{ file.sha256[:16] }}…</code></td><td>{{ file.last_checked_at }}</td></tr>
    {% endfor %}
  </table>
  {% else %}
  <p>No files baselined yet.</p>
  {% endif %}
</body>
</html>
"""


def create_app(db_path: str | Path) -> Flask:
    """Build the Flask app around an existing (or new) alert database."""
    app = Flask(__name__)
    store = AlertStore(db_path)
    app.config["ALERT_STORE"] = store

    @app.get("/")
    def index() -> str:
        from flask import render_template_string

        return render_template_string(
            PAGE,
            total=store.total_alerts(),
            counts=store.severity_counts(),
            alerts=store.recent_alerts(limit=50),
            files=store.monitored_files(),
        )

    @app.get("/api/alerts")
    def api_alerts():
        limit = min(request.args.get("limit", default=50, type=int), 500)
        severity = request.args.get("severity")
        return jsonify(store.recent_alerts(limit=limit, severity=severity))

    @app.get("/api/stats")
    def api_stats():
        return jsonify(
            {
                "total_alerts": store.total_alerts(),
                "severity_counts": store.severity_counts(),
                "monitored_files": store.monitored_files(),
            }
        )

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok"})

    return app
