"""Domain sources: each yields DomainEvent objects."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class DomainEvent:
    domain: str
    source: str
    seen_at: datetime
    extra: dict = field(default_factory=dict)
