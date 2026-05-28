"""
CSV / text-stream pipeline. Reads a file row-by-row, runs each cell through
the Anonymizer, writes the sanitized output, and emits a JSON audit report
of how many PII items of each type were masked.
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Iterable

from .anonymizer import Anonymizer, MaskStrategy, PIIType


def anonymize_text(text: str, **kwargs) -> str:
    return Anonymizer(**kwargs).anonymize(text)


def anonymize_csv(
    src: str | Path,
    dst: str | Path,
    *,
    strategy: MaskStrategy = MaskStrategy.PARTIAL,
    hash_salt: str = "",
    types: Iterable[PIIType] | None = None,
    report_path: str | Path | None = None,
) -> dict:
    """
    Stream `src` CSV → `dst` CSV, masking PII in every cell.

    Returns an audit dict with per-type counts. Pass `report_path` to also
    persist the report as JSON next to the output.
    """
    anonymizer = Anonymizer(strategy=strategy, hash_salt=hash_salt, types=types)
    counter: Counter[str] = Counter()
    rows_processed = 0

    src_path = Path(src)
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    with src_path.open("r", encoding="utf-8", newline="") as fin, \
         dst_path.open("w", encoding="utf-8", newline="") as fout:
        reader = csv.reader(fin)
        writer = csv.writer(fout)
        try:
            header = next(reader)
        except StopIteration:
            return {"rows": 0, "masked": {}}
        writer.writerow(header)

        for row in reader:
            rows_processed += 1
            masked_row = []
            for cell in row:
                for pii_type, _ in anonymizer.find(cell):
                    counter[pii_type.value] += 1
                masked_row.append(anonymizer.anonymize(cell))
            writer.writerow(masked_row)

    report = {"rows": rows_processed, "masked": dict(counter)}
    if report_path is not None:
        Path(report_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
