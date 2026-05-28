"""
Interactive demo. Paste any text and watch PII get masked on the fly.
Type 'quit' (or hit Ctrl+C) to leave.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pii_anonymizer import Anonymizer, MaskStrategy


def main() -> None:
    print()
    print("Live PII demo. Type or paste text, press Enter to see it masked.")
    print("Type 'quit' to exit, 'hash' to switch to hash mode, 'partial' to switch back.")
    print()

    strategy = MaskStrategy.PARTIAL
    anonymizer = Anonymizer(strategy=strategy)

    while True:
        try:
            line = input(">>> ")
        except (EOFError, KeyboardInterrupt):
            print()
            return

        cmd = line.strip().lower()
        if cmd in ("quit", "exit", "q"):
            return
        if cmd == "hash":
            strategy = MaskStrategy.HASH
            anonymizer = Anonymizer(strategy=strategy, hash_salt="demo-salt")
            print("[switched to HASH mode — same input always produces same token]")
            continue
        if cmd == "partial":
            strategy = MaskStrategy.PARTIAL
            anonymizer = Anonymizer(strategy=strategy)
            print("[switched to PARTIAL mode]")
            continue
        if cmd == "full":
            strategy = MaskStrategy.FULL
            anonymizer = Anonymizer(strategy=strategy)
            print("[switched to FULL mode]")
            continue
        if not line:
            continue

        masked = anonymizer.anonymize(line)
        found = anonymizer.find(line)
        print(f"    -> {masked}")
        if found:
            summary = ", ".join(f"{t.value}" for t, _ in found)
            print(f"    [{len(found)} PII item(s) caught: {summary}]")
        else:
            print("    [no PII detected]")
        print()


if __name__ == "__main__":
    main()
