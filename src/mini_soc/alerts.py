"""Alert data model shared by every detector in Mini SOC IDS."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Alert severity levels, ordered from least to most serious."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Alert:
    """One security event worth showing to an analyst.

    Attributes:
        category: Machine-readable detector name, e.g. ``port_scan``.
        title: Short human-readable headline.
        description: What happened and why it matters.
        severity: How urgently a human should look at it.
        source_ip: Address the activity came from (``local`` for file events).
        evidence: Small JSON-serialisable details that support the alert.
        created_at: UTC timestamp; set automatically when omitted.
    """

    category: str
    title: str
    description: str
    severity: Severity
    source_ip: str
    evidence: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation of the alert."""
        return {
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "source_ip": self.source_ip,
            "evidence": self.evidence,
            "created_at": self.created_at.astimezone(timezone.utc).isoformat(),
        }
