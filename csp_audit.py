"""Inspect a Content-Security-Policy header for structure and notable source tokens."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DIRECTIVE = re.compile(r"^[A-Za-z0-9-]+$")
UNSAFE = {"'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "*", "http:", "https:"}
_BASE64_VALUE = r"[A-Za-z0-9+/_-]+={0,2}"
_NONCE_SOURCE = re.compile(rf"^'nonce-{_BASE64_VALUE}'$", re.IGNORECASE)
_HASH_SOURCE = re.compile(rf"^'(?:sha256|sha384|sha512)-{_BASE64_VALUE}'$", re.IGNORECASE)


def audit(policy: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for serialized_policy in policy.split(","):
        seen: set[str] = set()
        for segment in serialized_policy.split(";"):
            words = segment.split()
            if not words:
                continue
            directive, *sources = words
            key = directive.lower()
            if not DIRECTIVE.fullmatch(directive):
                findings.append({"level": "error", "message": f"invalid directive name: {directive}"})
                continue
            if key in seen:
                findings.append({"level": "error", "message": f"duplicate directive: {directive}"})
            seen.add(key)
            for source in sources:
                token = source.lower()
                if token in UNSAFE:
                    findings.append({"level": "review", "message": f"{directive} contains broad or unsafe source token {source}"})
                elif token.startswith("'nonce-") and not _NONCE_SOURCE.fullmatch(source):
                    findings.append({"level": "error", "message": f"malformed nonce source: {source}"})
                elif token.startswith(("'sha256-", "'sha384-", "'sha512-")) and not _HASH_SOURCE.fullmatch(source):
                    findings.append({"level": "error", "message": f"malformed hash source: {source}"})
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect a CSP header string; no network request or browser is used.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--value", help="CSP header value")
    source.add_argument("--file", type=Path, help="UTF-8 text file containing one CSP value")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        value = args.value if args.value is not None else args.file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError) as exc:
        print(f"ERROR: cannot read policy: {exc}", file=sys.stderr)
        return 2
    findings = audit(value)
    errors = [item for item in findings if item["level"] == "error"]
    if args.json:
        print(json.dumps({"findings": findings, "validStructure": not errors, "reviewFindings": sum(f["level"] == "review" for f in findings)}, ensure_ascii=False, indent=2))
    elif findings:
        for item in findings:
            print(f"{item['level'].upper()}: {item['message']}")
    else:
        print("OK: no duplicate or malformed CSP directives detected")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
