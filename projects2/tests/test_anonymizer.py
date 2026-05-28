"""
Adversarial test suite. The goal is not just "does it work on a nice
input" — it's to *deliberately* sneak PII past the pipeline and prove
the regex catches every variant, while still leaving non-PII text alone.
"""

from __future__ import annotations

import csv
import re

import pytest

from pii_anonymizer import Anonymizer, MaskStrategy, PIIType
from pii_anonymizer.pipeline import anonymize_csv


# --- Test fixtures: known-good PII samples --------------------------------
#
# These are Luhn-valid test card numbers published by major card brands
# specifically for development. None of them route to real accounts.
VALID_TEST_CARDS = [
    "4111111111111111",       # Visa
    "4012888888881881",       # Visa
    "5555555555554444",       # Mastercard
    "5105105105105100",       # Mastercard
    "378282246310005",        # Amex (15 digits)
    "371449635398431",        # Amex
    "6011111111111117",       # Discover
    "30569309025904",         # Diners (14 digits)
    "3530111333300000",       # JCB
]

VALID_EMAILS = [
    "juan@gmail.com",
    "maria.santos@company.co.uk",
    "j.dela.cruz+filter@subdomain.example.org",
    "user_123@mail-server.io",
    "a@b.co",
    "Name.Surname@Example.COM",
]

VALID_PHONES = [
    "+639171234567",
    "+63 917 123 4567",
    "(02) 8123 4567",
    "+1-555-867-5309",
    "555-867-5309",
    "555.867.5309",
    "09171234567",
]

VALID_SSNS = ["123-45-6789", "987-65-4321"]
VALID_IPS = ["192.168.1.1", "10.0.0.255", "172.16.254.1", "8.8.8.8"]


# -------------------------------------------------------------------------
# 1. The security guarantee: 100% catch rate on known PII
# -------------------------------------------------------------------------

@pytest.mark.parametrize("card", VALID_TEST_CARDS)
def test_every_valid_card_is_caught(card):
    text = f"Customer paid with {card} yesterday."
    assert card not in Anonymizer().anonymize(text), (
        f"LEAK: card {card} survived anonymization"
    )


@pytest.mark.parametrize("email", VALID_EMAILS)
def test_every_email_is_caught(email):
    text = f"Contact: {email}"
    out = Anonymizer().anonymize(text)
    assert email not in out, f"LEAK: email {email} survived"


@pytest.mark.parametrize("phone", VALID_PHONES)
def test_every_phone_is_caught(phone):
    text = f"Call me at {phone} anytime."
    out = Anonymizer().anonymize(text)
    digits = re.sub(r"\D", "", phone)
    assert digits not in re.sub(r"\D", "", out), f"LEAK: phone {phone} survived"


@pytest.mark.parametrize("ssn", VALID_SSNS)
def test_every_ssn_is_caught(ssn):
    out = Anonymizer().anonymize(f"SSN on file: {ssn}")
    assert ssn not in out


@pytest.mark.parametrize("ip", VALID_IPS)
def test_every_ip_is_caught(ip):
    out = Anonymizer().anonymize(f"Login from {ip} at 03:14 UTC")
    assert ip not in out


# -------------------------------------------------------------------------
# 2. Sneaky variants — the part HR actually cares about
# -------------------------------------------------------------------------

@pytest.mark.parametrize("sneaky", [
    "4111-1111-1111-1111",         # dashes
    "4111 1111 1111 1111",         # spaces
    "4111  1111  1111  1111",      # double spaces
    "Card:4111111111111111.",      # glued to punctuation
    "(4111111111111111)",          # wrapped in parens
])
def test_sneaky_card_formatting_is_caught(sneaky):
    out = Anonymizer().anonymize(sneaky)
    assert "4111111111111111" not in re.sub(r"[\s\-]", "", out)


@pytest.mark.parametrize("sneaky", [
    "<juan@gmail.com>",
    "juan@gmail.com.",
    "Email:juan@gmail.com,please",
    "JUAN@GMAIL.COM",
])
def test_sneaky_email_formatting_is_caught(sneaky):
    out = Anonymizer().anonymize(sneaky)
    assert "juan@gmail.com" not in out.lower()


def test_multiple_pii_in_one_string():
    text = (
        "Hi, I'm Juan. Email juan@gmail.com, phone +63 917 123 4567, "
        "card 4111-1111-1111-1111, SSN 123-45-6789, IP 192.168.1.1."
    )
    out = Anonymizer().anonymize(text)
    assert "juan@gmail.com" not in out
    assert "4111" not in re.sub(r"[\s\-]", "", out)[:-4]  # last4 may remain
    assert "123-45-6789" not in out
    assert "192.168.1.1" not in out


# -------------------------------------------------------------------------
# 3. The flip side: don't mangle non-PII data
# -------------------------------------------------------------------------

@pytest.mark.parametrize("benign", [
    "The quick brown fox jumps over the lazy dog.",
    "Order #12345 shipped on 2026-05-28 for $1,299.00.",
    "Version 1.2.3.4 was released last month.",  # looks like IP — but matches IP intentionally
    "Random digits: 99 100 200 300 400.",
    "Just an @ sign without an email.",
])
def test_does_not_mangle_non_pii(benign):
    # We allow IP-looking version strings to mask — that's a known limitation —
    # but everything else should pass through unchanged.
    a = Anonymizer(types={PIIType.EMAIL, PIIType.CREDIT_CARD, PIIType.SSN, PIIType.PHONE})
    assert a.anonymize(benign) == benign


def test_invalid_card_numbers_pass_through():
    # 16 digits that fail the Luhn check — must NOT be masked as a card.
    bad = "Order ref 1234567890123456 was processed."
    out = Anonymizer(types={PIIType.CREDIT_CARD}).anonymize(bad)
    assert out == bad


def test_short_digit_runs_pass_through():
    text = "Call extension 1234 or room 5678."
    out = Anonymizer(types={PIIType.CREDIT_CARD}).anonymize(text)
    assert out == text


# -------------------------------------------------------------------------
# 4. Masking strategies behave as advertised
# -------------------------------------------------------------------------

def test_partial_email_mask_keeps_domain():
    out = Anonymizer(strategy=MaskStrategy.PARTIAL).anonymize("juan@gmail.com")
    assert out.endswith("@gmail.com")
    assert out.startswith("j")
    assert "*" in out


def test_partial_card_mask_keeps_last_four():
    out = Anonymizer(strategy=MaskStrategy.PARTIAL).anonymize("4111111111111111")
    assert out.endswith("1111")
    assert out.count("*") == 12


def test_full_mask_replaces_with_token():
    out = Anonymizer(strategy=MaskStrategy.FULL).anonymize("juan@gmail.com")
    assert out == "[REDACTED:EMAIL]"


def test_hash_strategy_is_deterministic_with_same_salt():
    a1 = Anonymizer(strategy=MaskStrategy.HASH, hash_salt="pepper")
    a2 = Anonymizer(strategy=MaskStrategy.HASH, hash_salt="pepper")
    assert a1.anonymize("juan@gmail.com") == a2.anonymize("juan@gmail.com")


def test_hash_strategy_differs_with_different_salt():
    a1 = Anonymizer(strategy=MaskStrategy.HASH, hash_salt="salt-a")
    a2 = Anonymizer(strategy=MaskStrategy.HASH, hash_salt="salt-b")
    assert a1.anonymize("juan@gmail.com") != a2.anonymize("juan@gmail.com")


def test_hash_output_does_not_contain_original():
    out = Anonymizer(strategy=MaskStrategy.HASH, hash_salt="x").anonymize("juan@gmail.com")
    assert "juan" not in out
    assert "gmail" not in out


# -------------------------------------------------------------------------
# 5. Pipeline / CSV integration
# -------------------------------------------------------------------------

def _write_csv(path, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        csv.writer(f).writerows(rows)


def test_csv_pipeline_masks_every_cell_and_reports(tmp_path):
    src = tmp_path / "raw.csv"
    dst = tmp_path / "clean.csv"
    report = tmp_path / "report.json"

    _write_csv(src, [
        ["id", "name", "email", "card", "note"],
        ["1", "Juan", "juan@gmail.com", "4111-1111-1111-1111", "VIP"],
        ["2", "Maria", "maria@example.org", "5555 5555 5555 4444", "called 09171234567"],
    ])

    audit = anonymize_csv(src, dst, report_path=report)

    assert audit["rows"] == 2
    assert audit["masked"]["email"] == 2
    assert audit["masked"]["credit_card"] == 2

    sanitized = dst.read_text(encoding="utf-8")
    assert "juan@gmail.com" not in sanitized
    assert "maria@example.org" not in sanitized
    assert "4111111111111111" not in re.sub(r"[\s\-]", "", sanitized)
    assert "5555555555554444" not in re.sub(r"[\s\-]", "", sanitized)
    # Non-PII columns survive.
    assert "VIP" in sanitized
    assert "Juan" in sanitized


def test_csv_pipeline_handles_empty_file(tmp_path):
    src = tmp_path / "empty.csv"
    dst = tmp_path / "out.csv"
    src.write_text("", encoding="utf-8")
    audit = anonymize_csv(src, dst)
    assert audit == {"rows": 0, "masked": {}}


# -------------------------------------------------------------------------
# 6. Property-style: a corpus of fuzzed cards
# -------------------------------------------------------------------------

def _luhn_valid(n: int) -> str:
    """Generate a Luhn-valid 16-digit card from a seed."""
    base = str(n).zfill(15)
    total = 0
    for i, ch in enumerate(reversed(base)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    check = (10 - total % 10) % 10
    return base + str(check)


def test_fuzz_one_thousand_synthetic_cards_all_caught():
    """Generate 1,000 Luhn-valid synthetic cards and prove none leak."""
    anonymizer = Anonymizer()
    leaks = []
    for seed in range(1000):
        card = _luhn_valid(seed * 7919 + 1)  # spread across digit-space
        out = anonymizer.anonymize(f"PAN={card}")
        # Last 4 are intentionally preserved by partial mask, so check that
        # the *full* number is gone.
        if card in out.replace("*", ""):
            leaks.append(card)
    assert leaks == [], f"{len(leaks)} cards leaked: {leaks[:5]}"
