# csp-policy-audit

Local inspector for a Content-Security-Policy header value, including comma-separated policy lists. It detects malformed/duplicate directive names within each policy, validates nonce and hash source base64-value syntax, and flags broad source tokens such as `*`, `http:`, `'unsafe-inline'`, and `'unsafe-eval'` for review. It does not fetch a website or claim a complete security assessment. See the [CSP Level 3 policy-list grammar](https://www.w3.org/TR/CSP/#policies) and [source expression grammar](https://www.w3.org/TR/CSP3/#grammardef-nonce-source).

## Requirements

Python 3.11 or newer. Standard library only.

## Usage

```powershell
python csp_audit.py --value "default-src 'self'; script-src 'self'"
python csp_audit.py --file csp-header.txt --json
```

Structural errors return exit code 1. Review-level source tokens are reported separately and do not alone fail parsing. Exit code 2 indicates an unreadable input file.

## Tests

```powershell
python -m unittest -v
```

## License

MIT. See [LICENSE](LICENSE).
