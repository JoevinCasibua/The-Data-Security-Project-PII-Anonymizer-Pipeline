"""
Command-line entry point.

    python -m pii_anonymizer customers.csv sanitized.csv
    python -m pii_anonymizer customers.csv sanitized.csv --strategy hash --salt mysecret
    python -m pii_anonymizer customers.csv sanitized.csv --report audit.json
"""

from __future__ import annotations

import argparse
import json
import sys

from .anonymizer import MaskStrategy, PIIType
from .pipeline import anonymize_csv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pii-anonymizer",
        description="Mask PII (emails, phones, credit cards, SSNs, IPs) in a CSV file.",
    )
    parser.add_argument("src", help="Input CSV path")
    parser.add_argument("dst", help="Output CSV path")
    parser.add_argument(
        "--strategy",
        choices=[s.value for s in MaskStrategy],
        default=MaskStrategy.PARTIAL.value,
        help="How to mask matches (default: partial)",
    )
    parser.add_argument(
        "--salt",
        default="",
        help="Salt used when strategy=hash (keeps the mapping unguessable)",
    )
    parser.add_argument(
        "--types",
        nargs="+",
        choices=[t.value for t in PIIType],
        help="Only mask these PII types (default: all)",
    )
    parser.add_argument(
        "--report",
        help="Optional path to write a JSON audit report",
    )
    args = parser.parse_args(argv)

    types = [PIIType(t) for t in args.types] if args.types else None
    report = anonymize_csv(
        args.src,
        args.dst,
        strategy=MaskStrategy(args.strategy),
        hash_salt=args.salt,
        types=types,
        report_path=args.report,
    )
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
