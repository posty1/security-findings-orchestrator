import hashlib
import re

from .models import Finding, WorkItem


BASE_SCORE = {"critical": 70, "high": 50, "medium": 30, "low": 10}
CRITICALITY = {"critical": 15, "high": 10, "medium": 5, "low": 0}


def score(finding: Finding) -> int:
    value = BASE_SCORE.get(finding.severity.lower(), 10)
    value += 15 if finding.internet_exposed else 0
    value += 10 if finding.exploitable else 0
    value += CRITICALITY.get(finding.asset_criticality.lower(), 0)
    value += 5 if finding.age_days >= 30 else 0
    return min(value, 100)


def priority(value: int) -> str:
    if value >= 85:
        return "P0"
    if value >= 65:
        return "P1"
    if value >= 40:
        return "P2"
    return "P3"


def fingerprint(finding: Finding) -> str:
    normalized_title = re.sub(r"[^a-z0-9]+", "-", finding.title.lower()).strip("-")
    raw = f"{finding.asset.lower()}|{normalized_title}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def owner_for(finding: Finding, routing: dict[str, str]) -> str:
    return routing.get(finding.account, routing.get(finding.asset_type, routing.get("default", "security-operations")))


def orchestrate(findings: list[Finding], routing: dict[str, str]) -> list[WorkItem]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(fingerprint(finding), []).append(finding)

    work: list[WorkItem] = []
    for key, group in grouped.items():
        representative = max(group, key=score)
        risk = score(representative)
        sources = tuple(sorted(f"{item.source}:{item.finding_id}" for item in group))
        description = (
            f"Asset: {representative.asset}\nAccount: {representative.account}\n"
            f"Risk score: {risk}/100\nEvidence: {representative.description}\n"
            f"Correlated findings: {', '.join(sources)}"
        )
        work.append(
            WorkItem(
                fingerprint=key,
                priority=priority(risk),
                score=risk,
                owner=owner_for(representative, routing),
                summary=f"[{priority(risk)}] {representative.title} on {representative.asset}",
                description=description,
                labels=("security-finding", representative.source.lower(), representative.asset_type.lower()),
                source_ids=sources,
            )
        )
    return sorted(work, key=lambda item: (-item.score, item.summary))
