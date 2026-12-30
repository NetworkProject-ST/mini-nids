from dataclasses import dataclass, asdict


@dataclass
class Alert:
    detector: str
    severity: str
    src: str
    dst: str
    reason: str
    timestamp: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)
