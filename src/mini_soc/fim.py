"""File Integrity Monitoring (FIM) with SHA-256 hashes and watchdog.

The idea is simple and powerful: record a cryptographic hash of files
that should not change (configs, scripts, web roots). If the hash later
differs, something modified the file — exactly the kind of quiet change
a SOC wants to know about.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

from .alerts import Alert, Severity
from .database import AlertStore


def hash_file(path: str | Path, chunk_size: int = 65_536) -> str:
    """Return the SHA-256 hex digest of a file, reading it in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


class FileIntegrityMonitor:
    """Baselines files in the database and reports unexpected changes."""

    def __init__(
        self,
        store: AlertStore,
        on_alert: Callable[[Alert], None] | None = None,
    ) -> None:
        self.store = store
        # By default alerts go straight into the same store as network alerts.
        self.on_alert = on_alert or store.add_alert

    def baseline(self, paths: Iterable[str | Path]) -> list[str]:
        """Record the current hash of each existing file as trusted."""
        baselined: list[str] = []
        for raw_path in paths:
            path = Path(raw_path).expanduser().resolve()
            if not path.is_file():
                raise FileNotFoundError(f"Cannot baseline missing file: {path}")
            stat = path.stat()
            self.store.upsert_monitored_file(
                path=str(path),
                sha256=hash_file(path),
                size_bytes=stat.st_size,
                modified_at=datetime.fromtimestamp(
                    stat.st_mtime, tz=timezone.utc
                ).isoformat(),
                status="ok",
            )
            baselined.append(str(path))
        return baselined

    def check(self) -> list[Alert]:
        """Compare every baselined file with its stored hash."""
        alerts: list[Alert] = []
        for record in self.store.monitored_files():
            alert = self._check_one(record)
            if alert is not None:
                alerts.append(alert)
                self.on_alert(alert)
        return alerts

    def _check_one(self, record: dict) -> Alert | None:
        path = Path(record["path"])
        if not path.is_file():
            self.store.update_monitored_status(str(path), "missing")
            return Alert(
                category="file_integrity",
                title="Monitored file is missing",
                description=f"{path} was baselined but no longer exists.",
                severity=Severity.CRITICAL,
                source_ip="local",
                evidence={"path": str(path), "expected_sha256": record["sha256"]},
            )

        current_hash = hash_file(path)
        if current_hash == record["sha256"]:
            self.store.update_monitored_status(str(path), "ok")
            return None

        self.store.update_monitored_status(str(path), "modified")
        return Alert(
            category="file_integrity",
            title="Monitored file changed",
            description=(
                f"The SHA-256 hash of {path} no longer matches its baseline. "
                "Verify the change was authorised, then re-baseline the file."
            ),
            severity=Severity.CRITICAL,
            source_ip="local",
            evidence={
                "path": str(path),
                "expected_sha256": record["sha256"],
                "actual_sha256": current_hash,
            },
        )

    def watch(self, paths: Iterable[str | Path]) -> None:
        """Watch baselined files live with watchdog until interrupted.

        Watchdog reports filesystem events; each event triggers a hash
        check of the affected file, so alerts still come from comparing
        content — not merely from a file being touched.
        """
        from watchdog.events import FileSystemEventHandler
        from watchdog.observers import Observer

        watched = {str(Path(p).expanduser().resolve()) for p in paths}
        records = {r["path"]: r for r in self.store.monitored_files()}
        monitor = self

        class Handler(FileSystemEventHandler):
            def _handle(self, event) -> None:  # noqa: ANN001 - watchdog event
                if event.is_directory:
                    return
                changed = str(Path(event.src_path).resolve())
                if changed in watched and changed in records:
                    alert = monitor._check_one(records[changed])
                    if alert is not None:
                        monitor.on_alert(alert)
                        print(f"[FIM] {alert.title}: {changed}")

            on_modified = _handle
            on_created = _handle
            on_deleted = _handle
            on_moved = _handle

        observer = Observer()
        directories = {str(Path(p).parent) for p in watched}
        for directory in directories:
            observer.schedule(Handler(), directory, recursive=False)
        observer.start()
        print(f"Watching {len(watched)} file(s). Press Ctrl+C to stop.")
        try:
            observer.join()
        except KeyboardInterrupt:
            observer.stop()
        observer.join()
