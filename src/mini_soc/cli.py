"""Command-line interface: ``mini-soc <command>`` (or ``python -m mini_soc``)."""

from __future__ import annotations

import argparse
from pathlib import Path

from .database import AlertStore
from .demo import seed_demo
from .fim import FileIntegrityMonitor

DEFAULT_DB = "data/mini_soc.db"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini-soc",
        description="Mini SOC / Network Intrusion Detection System",
    )
    parser.add_argument("--db", default=DEFAULT_DB, help=f"SQLite database path (default: {DEFAULT_DB})")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="Generate safe synthetic alerts (no real traffic)")
    demo.add_argument("--reset", action="store_true", help="Clear existing alerts first")

    dash = sub.add_parser("dashboard", help="Run the Flask dashboard")
    dash.add_argument("--host", default="127.0.0.1")
    dash.add_argument("--port", type=int, default=5000)

    monitor = sub.add_parser("monitor", help="Live packet capture with Scapy (needs privileges)")
    monitor.add_argument("--interface", default=None, help="Network interface name")
    monitor.add_argument("--count", type=int, default=0, help="Packets to capture; 0 = until Ctrl+C")

    fim = sub.add_parser("fim", help="File integrity monitoring")
    fim_sub = fim.add_subparsers(dest="fim_command", required=True)
    baseline = fim_sub.add_parser("baseline", help="Record trusted hashes for files")
    baseline.add_argument("files", nargs="+")
    fim_sub.add_parser("check", help="Check baselined files for changes")
    watch = fim_sub.add_parser("watch", help="Watch files live with watchdog")
    watch.add_argument("files", nargs="+")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = AlertStore(args.db)

    if args.command == "demo":
        data_dir = Path(args.db).parent if str(args.db) != ":memory:" else Path("data")
        alerts = seed_demo(store, data_dir=data_dir, reset=args.reset)
        print(f"Demo complete: {len(alerts)} alert(s) generated and stored in {args.db}")
        for alert in alerts:
            print(f"  [{alert.severity.value.upper()}] {alert.title} (source: {alert.source_ip})")
        print("Next: mini-soc dashboard   then open http://127.0.0.1:5000")
        return 0

    if args.command == "dashboard":
        from .dashboard import create_app

        create_app(args.db).run(host=args.host, port=args.port)
        return 0

    if args.command == "monitor":
        from .capture import capture_live

        capture_live(store, interface=args.interface, packet_count=args.count)
        return 0

    if args.command == "fim":
        monitor = FileIntegrityMonitor(store)
        if args.fim_command == "baseline":
            for path in monitor.baseline(args.files):
                print(f"Baselined: {path}")
        elif args.fim_command == "check":
            alerts = monitor.check()
            if not alerts:
                print("All monitored files match their baselines.")
            for alert in alerts:
                print(f"[{alert.severity.value.upper()}] {alert.description}")
        elif args.fim_command == "watch":
            monitor.baseline(args.files)
            monitor.watch(args.files)
        return 0

    return 1  # pragma: no cover - argparse enforces the choices above


if __name__ == "__main__":
    raise SystemExit(main())
