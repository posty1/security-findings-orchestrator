import argparse
from collections import Counter

from .engine import orchestrate
from .io import load_findings, load_work, write_work


DEFAULT_ROUTING = {"production": "cloud-security", "endpoint": "endpoint-security", "default": "security-operations"}


def main() -> None:
    parser = argparse.ArgumentParser(description="Prioritize and route security findings")
    sub = parser.add_subparsers(dest="command", required=True)
    ingest = sub.add_parser("ingest")
    ingest.add_argument("input")
    ingest.add_argument("--output", default="remediation.json")
    summary = sub.add_parser("summary")
    summary.add_argument("input")
    args = parser.parse_args()

    if args.command == "ingest":
        findings = load_findings(args.input)
        work = orchestrate(findings, DEFAULT_ROUTING)
        write_work(args.output, work)
        print(f"Normalized {len(findings)} findings into {len(work)} remediation items: {args.output}")
    else:
        work = load_work(args.input)
        counts = Counter(str(item["priority"]) for item in work)
        print("Remediation queue: " + ", ".join(f"{key}={counts[key]}" for key in sorted(counts)))


if __name__ == "__main__":
    main()
