# Security Findings Orchestrator

A Python internal-tool prototype that normalizes findings from multiple security sources, calculates consistent risk scores, deduplicates recurring issues, assigns remediation owners, and creates Jira-ready work items.

## Security engineering use case

Cloud, endpoint, vulnerability, and network tools describe risk differently. This project creates one remediation workflow while preserving source evidence and providing a clear reason for every priority decision.

## Quick start

```bash
python -m findings_orchestrator.cli ingest examples/findings.json --output remediation.json
python -m findings_orchestrator.cli summary remediation.json
```

Python 3.10+; no third-party runtime dependencies.

## Features

- Normalizes heterogeneous findings into a stable schema
- Risk scores based on severity, internet exposure, exploitability, asset criticality, and finding age
- Deterministic fingerprints for deduplication
- Routing by cloud account, technology, or business owner
- Jira-ready issue payload generation
- Dry-run by default; no external changes or credentials required
- Structured logs suitable for CI/CD or scheduled automation

## Tests

```bash
python -m unittest discover -s tests -v
```

## Production extension points

Add adapters for AWS Security Hub, Microsoft Defender for Cloud, Wiz, CrowdStrike, or Tenable. Send the generated payloads through a separately authenticated Jira/ServiceNow client, with secrets supplied by a vault or CI/CD identity.

Sample data is synthetic.

## License

MIT
