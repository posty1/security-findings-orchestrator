import unittest

from findings_orchestrator.engine import fingerprint, orchestrate, score
from findings_orchestrator.models import Finding


def finding(**overrides: object) -> Finding:
    values = {
        "source": "scanner", "finding_id": "1", "title": "Open bucket", "severity": "high",
        "asset": "bucket-a", "asset_type": "cloud", "account": "production",
        "internet_exposed": True, "exploitable": True, "asset_criticality": "high",
        "age_days": 31, "description": "evidence",
    }
    values.update(overrides)
    return Finding(**values)  # type: ignore[arg-type]


class EngineTests(unittest.TestCase):
    def test_risk_is_bounded(self) -> None:
        self.assertEqual(score(finding(severity="critical", asset_criticality="critical")), 100)

    def test_duplicate_findings_become_one_work_item(self) -> None:
        one = finding(source="tool-a", finding_id="a")
        two = finding(source="tool-b", finding_id="b")
        self.assertEqual(fingerprint(one), fingerprint(two))
        result = orchestrate([one, two], {"production": "cloud-security"})
        self.assertEqual(len(result), 1)
        self.assertEqual(len(result[0].source_ids), 2)
        self.assertEqual(result[0].owner, "cloud-security")


if __name__ == "__main__":
    unittest.main()
