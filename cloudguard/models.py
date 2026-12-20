from dataclasses import dataclass, asdict, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    resource: str
    region: str
    description: str
    remediation: str
    cis_control: str = ""
    mitre_technique: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d
