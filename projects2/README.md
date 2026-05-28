# PII Anonymizer Pipeline

A Python pipeline that ingests a raw CSV (or arbitrary text) containing real
customer data and replaces every piece of Personally Identifiable Information
— emails, phone numbers, credit cards, SSNs, IP addresses — with a masked or
hashed token. The rest of the data is left intact so developers can still
use it for realistic testing.

The point of the project is the **security guarantee**: a Pytest suite
deliberately tries to sneak fake PII through the pipeline and proves the
regex catches 100% of it, including dashes, spaces, mixed casing, and other
common evasion patterns.

## Why this matters

Under GDPR / the Philippines Data Privacy Act, a leaked production database
can result in massive fines. Developers still need realistic data to build
and test against, so the only sustainable answer is to **mask PII at the
source** before it ever leaves the production environment.

## Features

- **Detection** — regex patterns for email, phone, credit card (with a Luhn
  checksum to reject false positives), SSN, and IPv4.
- **Three masking strategies** —
  - `partial`: `juan@gmail.com` → `j***@gmail.com`, card → `************1111`
  - `full`: `[REDACTED:EMAIL]`
  - `hash`: deterministic salted SHA-256 token — preserves referential
    integrity (same input → same token) without being reversible.
- **CSV streaming pipeline** with a JSON audit report of how many items of
  each type were masked.
- **Adversarial pytest suite** that fuzzes 1,000 synthetic Luhn-valid cards
  and tries every sneaky formatting variant.

## Install

```bash
pip install -r requirements.txt
```

## CLI usage

```bash
# Partial mask (default)
python -m pii_anonymizer sample_data/customers.csv out/clean.csv

# Hash strategy with audit report
python -m pii_anonymizer sample_data/customers.csv out/clean.csv \
    --strategy hash --salt my-secret --report out/audit.json

# Mask only emails and cards
python -m pii_anonymizer sample_data/customers.csv out/clean.csv \
    --types email credit_card
```

## Library usage

```python
from pii_anonymizer import Anonymizer, MaskStrategy

a = Anonymizer(strategy=MaskStrategy.PARTIAL)
a.anonymize("Email juan@gmail.com, card 4111-1111-1111-1111")
# -> 'Email j***@gmail.com, card ************1111'
```

## Run the security suite

```bash
pytest -v
```

The suite includes:

1. **Catch-rate tests** — every published test card, every email/phone/SSN/IP
   variant must be masked. A failure here is reported as a `LEAK`.
2. **Sneaky formatting tests** — dashes, spaces, punctuation, mixed case.
3. **False-positive tests** — benign text, short digit runs, and Luhn-invalid
   numbers must pass through untouched.
4. **Strategy tests** — hash is deterministic per salt, full mask uses a
   token, partial preserves last-4.
5. **Pipeline tests** — end-to-end CSV in/out with audit report verification.
6. **Fuzz test** — 1,000 synthetic Luhn-valid cards generated on the fly;
   none may leak.

## Project layout

```
pii_anonymizer/
    anonymizer.py    # detection + masking engine
    pipeline.py      # CSV streaming pipeline
    cli.py           # command-line entry
    __main__.py
tests/
    test_anonymizer.py
sample_data/
    customers.csv
```
