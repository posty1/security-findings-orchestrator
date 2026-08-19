import json
from pathlib import Path

from .models import Finding, WorkItem


def load_findings(path: str) -> list[Finding]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return [Finding(**item) for item in data]


def write_work(path: str, work: list[WorkItem]) -> None:
    Path(path).write_text(json.dumps([item.to_dict() for item in work], indent=2) + "\n", encoding="utf-8")


def load_work(path: str) -> list[dict[str, object]]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
