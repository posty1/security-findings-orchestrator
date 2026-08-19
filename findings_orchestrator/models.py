from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    source: str
    finding_id: str
    title: str
    severity: str
    asset: str
    asset_type: str
    account: str
    internet_exposed: bool
    exploitable: bool
    asset_criticality: str
    age_days: int
    description: str


@dataclass(frozen=True)
class WorkItem:
    fingerprint: str
    priority: str
    score: int
    owner: str
    summary: str
    description: str
    labels: tuple[str, ...]
    source_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        value = asdict(self)
        value["labels"] = list(self.labels)
        value["source_ids"] = list(self.source_ids)
        return value
