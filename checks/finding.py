"""
Finding data class — represents a single audit result.
"""

from dataclasses import dataclass, field
from typing import Optional


SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


@dataclass
class Finding:
    severity: str          # "critical" | "warning" | "info"
    category: str          # e.g. "ILM Policy", "Rollover Health"
    title: str             # Short description
    detail: str            # Full explanation
    remediation: str       # Suggested fix
    index: Optional[str] = None
    policy: Optional[str] = None
    phase: Optional[str] = None
    step: Optional[str] = None
    extra: dict = field(default_factory=dict)

    def severity_rank(self):
        return SEVERITY_ORDER.get(self.severity, 99)

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items() if v is not None and v != {}}
