import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from csp_audit import audit, main


class CSPAuditTests(unittest.TestCase):
    def test_comma_separated_policies_are_audited_independently(self):
        self.assertEqual(audit("default-src 'self', default-src 'none'"), [])
        findings = audit("default-src 'self', script-src 'self'; script-src 'none'")
        self.assertTrue(any("duplicate directive: script-src" in item["message"] for item in findings))

    def test_invalid_directive_in_later_policy_is_reported(self):
        findings = audit("default-src 'self', bad_name x")
        self.assertTrue(any("invalid directive name: bad_name" in item["message"] for item in findings))

    def test_well_formed_policy(self):
        self.assertEqual(audit("default-src 'self'; img-src 'self' data:"), [])

    def test_duplicate_directive_case_insensitive(self):
        findings = audit("default-src 'self'; DEFAULT-SRC https:")
        self.assertTrue(any("duplicate directive" in item["message"] for item in findings))

    def test_review_tokens_are_not_parse_errors(self):
        findings = audit("script-src 'unsafe-inline' 'unsafe-eval' *")
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(item["level"] == "review" for item in findings))

    def test_invalid_directive_and_nonce(self):
        findings = audit("bad_name x; script-src 'nonce-broken")
        self.assertTrue(any("invalid directive" in item["message"] for item in findings))
        self.assertTrue(any("malformed nonce" in item["message"] for item in findings))

    def test_directive_name_grammar_allows_digit_and_hyphen_first(self):
        self.assertEqual(audit("1st-party-src 'self'; -vendor-src 'self'"), [])

    def test_empty_nonce_and_malformed_hash_algorithms(self):
        for source in ("'nonce-'", "'sha256-'", "'sha384-broken", "'sha512-broken"):
            with self.subTest(source=source):
                findings = audit(f"script-src {source}")
                self.assertTrue(
                    any(
                        "malformed nonce" in item["message"]
                        or "malformed hash" in item["message"]
                        for item in findings
                    )
                )
        self.assertEqual(audit("script-src 'sha384-YWJj' 'sha512-ZGVm'"), [])

    def test_nonce_and_hash_base64_value_grammar(self):
        valid = "script-src 'nonce-aA-_+/' 'sha256-YWJjZA==' 'sha384-YWJjZA=' 'sha512-YWJjZA'"
        self.assertEqual(audit(valid), [])
        for source, expected in (
            ("'nonce-!'", "malformed nonce"),
            ("'nonce-ab=c'", "malformed nonce"),
            ("'sha256-!'", "malformed hash"),
            ("'sha384-ab=c'", "malformed hash"),
            ("'sha512-ab==='", "malformed hash"),
        ):
            with self.subTest(source=source):
                findings = audit(f"script-src {source}")
                self.assertTrue(any(expected in item["message"] for item in findings))

    def test_cli_json(self):
        with patch("sys.stdout") as output:
            self.assertEqual(main(["--value", "default-src 'self'; script-src 'unsafe-eval'", "--json"]), 0)
            report = json.loads("".join(call.args[0] for call in output.write.call_args_list))
        self.assertTrue(report["validStructure"])
        self.assertEqual(report["reviewFindings"], 1)

    def test_file_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(main(["--file", str(Path(tmp) / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
