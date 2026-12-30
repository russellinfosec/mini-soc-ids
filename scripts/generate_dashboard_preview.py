"""Generate docs/images/dashboard-preview.svg from a real demo-mode run.

The preview is rendered from the alerts the detection engine actually
produces in demo mode (the same data the Flask dashboard displays), so
the README image can never drift from what the code does. Re-run after
changing demo data:

    python scripts/generate_dashboard_preview.py
"""

from __future__ import annotations

import sys
import tempfile
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mini_soc.dashboard import create_app  # noqa: E402
from mini_soc.database import AlertStore  # noqa: E402
from mini_soc.demo import seed_demo  # noqa: E402

SEVERITY_COLOURS = {
    "critical": "#f87171",
    "high": "#fb923c",
    "medium": "#facc15",
    "low": "#38bdf8",
}


def build_svg(store: AlertStore) -> str:
    counts = store.severity_counts()
    alerts = store.recent_alerts(limit=6)
    files = store.monitored_files()

    width, height = 1100, 640
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="system-ui, sans-serif">',
        f'<rect width="{width}" height="{height}" rx="16" fill="#0f172a"/>',
        '<text x="40" y="58" font-size="34" font-weight="700" fill="#e2e8f0">Mini SOC IDS</text>',
        f'<text x="40" y="86" font-size="16" fill="#94a3b8">'
        f'{store.total_alerts()} alert(s) recorded — demo mode data</text>',
    ]

    # Severity cards
    for index, level in enumerate(["critical", "high", "medium", "low"]):
        x = 40 + index * 262
        parts.append(f'<rect x="{x}" y="110" width="242" height="104" rx="12" fill="#1e293b"/>')
        parts.append(
            f'<text x="{x + 20}" y="162" font-size="40" font-weight="700" '
            f'fill="{SEVERITY_COLOURS[level]}">{counts[level]}</text>'
        )
        parts.append(
            f'<text x="{x + 20}" y="192" font-size="16" fill="#e2e8f0">'
            f'{level.capitalize()} severity</text>'
        )

    # Recent alerts table
    parts.append(
        '<text x="40" y="262" font-size="22" font-weight="700" fill="#e2e8f0">Recent alerts</text>'
    )
    y = 286
    parts.append(f'<rect x="40" y="{y - 26}" width="1020" height="{len(alerts) * 44 + 16}" rx="12" fill="#1e293b"/>')
    for alert in alerts:
        colour = SEVERITY_COLOURS[alert["severity"]]
        parts.append(
            f'<text x="60" y="{y + 6}" font-size="14" font-weight="700" fill="{colour}">'
            f'{escape(alert["severity"].upper())}</text>'
        )
        parts.append(
            f'<text x="170" y="{y + 6}" font-size="15" fill="#a5b4fc">'
            f'{escape(alert["source_ip"])}</text>'
        )
        parts.append(
            f'<text x="340" y="{y + 6}" font-size="15" fill="#e2e8f0">'
            f'{escape(alert["title"])}</text>'
        )
        y += 44

    # Monitored files line
    y += 28
    parts.append(
        f'<text x="40" y="{y}" font-size="22" font-weight="700" fill="#e2e8f0">Monitored files</text>'
    )
    for record in files:
        y += 32
        name = Path(record["path"]).name
        parts.append(
            f'<text x="40" y="{y}" font-size="15" fill="#a5b4fc">{escape(name)}</text>'
            f'<text x="420" y="{y}" font-size="15" fill="#e2e8f0">status: {escape(record["status"])}</text>'
            f'<text x="640" y="{y}" font-size="15" fill="#94a3b8">'
            f'SHA-256 {escape(record["sha256"][:16])}…</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "demo.db"
        store = AlertStore(db_path)
        seed_demo(store, data_dir=tmp, reset=True)

        # Prove the real dashboard renders this exact data before drawing it.
        client = create_app(db_path).test_client()
        assert client.get("/").status_code == 200
        assert client.get("/api/stats").get_json()["total_alerts"] == store.total_alerts()

        output = Path(__file__).resolve().parents[1] / "docs" / "images" / "dashboard-preview.svg"
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(build_svg(store), encoding="utf-8")
        print(f"Wrote {output} from {store.total_alerts()} demo alerts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
