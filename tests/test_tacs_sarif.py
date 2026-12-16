# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Y2038.com LLC
"""Tests for SARIF pilot helpers in tacs_report.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import test_tacs_report as base

HELPER = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "tacs_report.py"
_spec = importlib.util.spec_from_file_location("tacs_report", HELPER)
tacs_report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tacs_report)

REVISION = "a617ac7bbc8d047f18c2c64c02c9ff744bf75300"
CHECKOUT = "a" * 40
CATEGORY = tacs_report.DEFAULT_SARIF_CATEGORY


def make_sarif(candidates, *, prefix="src", uri_for=None):
    results = []
    rules = {}
    for candidate in candidates:
        rule_id = candidate.get("rule_id") or f"TACS-DISC-{candidate['discovery_method']}"
        rules[rule_id] = {
            "id": rule_id,
            "shortDescription": {"text": rule_id},
            "defaultConfiguration": {"level": "note"},
        }
        uri = f"{prefix}/{candidate['file']}"
        if uri_for is not None:
            uri = uri_for(candidate, uri)
        results.append(
            {
                "ruleId": rule_id,
                "level": "note",
                "message": {
                    "text": (
                        f"TACS review candidate: {candidate['symbol']}. "
                        "LLM analysis was not requested. "
                        f"{tacs_report.QUALIFICATIONS[0]}"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": candidate["line"]},
                        }
                    }
                ],
                "partialFingerprints": {tacs_report.FINGERPRINT_PROPERTY: "abc"},
                "properties": {
                    "tacsCandidateId": candidate["candidate_id"],
                    "tacsDiscoveryMethod": candidate["discovery_method"],
                    "tacsSymbol": candidate["symbol"],
                    "tacsRisk": candidate["risk"],
                    "tacsAssessments": [],
                    "tacsAssessmentAvailability": "not_requested",
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TACS",
                        "fullDescription": {
                            "text": " ".join(tacs_report.QUALIFICATIONS)
                        },
                        "rules": list(rules.values()),
                    }
                },
                "properties": {
                    "tacsAnalysisStatus": "not_requested",
                    "tacsQualifications": list(tacs_report.QUALIFICATIONS),
                },
                "columnKind": "unicodeCodePoints",
                "results": results,
            }
        ],
    }


def demo_candidates():
    return [
        {
            "candidate_id": "c-arith",
            "file": "session.c",
            "line": 14,
            "symbol": "arithmetic_+",
            "risk": "medium",
            "discovery_method": "arithmetic_scanner",
            "rule_id": None,
        },
        {
            "candidate_id": "c-cast",
            "file": "session.c",
            "line": 21,
            "symbol": "cast_from_time",
            "risk": "high",
            "discovery_method": "time_t_cast",
            "rule_id": None,
        },
        {
            "candidate_id": "c-time",
            "file": "session.c",
            "line": 13,
            "symbol": "time",
            "risk": "high",
            "discovery_method": "catalog_symbol_match",
            "rule_id": "TACS-RULE-0040",
        },
    ]


def make_report_for(candidates):
    report = base.make_report(candidates=len(candidates), findings=1)
    report["candidates"] = [
        {
            "candidate_id": c["candidate_id"],
            "file": c["file"],
            "line": c["line"],
            "symbol": c["symbol"],
            "risk": c["risk"],
            "discovery_method": c["discovery_method"],
            "rule_id": c.get("rule_id"),
            "one_line_snippet": base.SNIPPET,
        }
        for c in candidates
    ]
    report["meta"]["candidate_summary"]["total"] = len(candidates)
    report["meta"]["candidate_summary"]["grouped"] = len(candidates)
    report["meta"]["candidate_summary"]["ungrouped"] = 0
    return report


class SarifValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        (self.root / "src").mkdir(parents=True)
        (self.root / "src" / "session.c").write_text(
            "\n".join(f"line{i}" for i in range(1, 40)) + "\n", encoding="utf-8"
        )
        (self.root / "src" / "other.c").write_text("int x;\n", encoding="utf-8")

    def problems(self, report, sarif):
        return tacs_report.sarif_document_problems(
            report, sarif, checkout_root=self.root, path_prefix="src"
        )

    def test_original_baseline_and_profile(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        self.assertEqual(self.problems(report, sarif), [])
        self.assertEqual(
            tacs_report.baseline_profile_problems(report, sarif, profile="demo"), []
        )

    def test_moved_lines_pass_general_validation_and_fail_baseline_profile(self):
        candidates = demo_candidates()
        for candidate in candidates:
            candidate["line"] += 2
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        self.assertEqual(self.problems(report, sarif), [])
        self.assertTrue(
            tacs_report.baseline_profile_problems(report, sarif, profile="demo")
        )

    def test_removed_representative_and_neither_representative(self):
        one = [c for c in demo_candidates() if c["candidate_id"] != "c-cast"]
        report = make_report_for(one)
        sarif = make_sarif(one)
        self.assertEqual(self.problems(report, sarif), [])
        self.assertTrue(tacs_report.baseline_profile_problems(report, sarif, profile="demo"))
        other = [c for c in demo_candidates() if c["candidate_id"] == "c-time"]
        report = make_report_for(other)
        sarif = make_sarif(other)
        self.assertEqual(self.problems(report, sarif), [])
        self.assertTrue(tacs_report.baseline_profile_problems(report, sarif, profile="demo"))

    def test_zero_candidate_report(self):
        report = make_report_for([])
        report["meta"]["candidate_summary"].update(
            total=0, grouped=0, ungrouped=0, functions_with_candidates=0, findings=0
        )
        report["meta"]["assessment_summary"]["findings"] = 0
        report["findings"] = []
        sarif = make_sarif([])
        self.assertEqual(self.problems(report, sarif), [])

    def test_count_mismatch_and_malformed_empty_results(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates[:-1])
        self.assertTrue(any("result count" in p for p in self.problems(report, sarif)))
        sarif = make_sarif([])
        sarif["runs"][0]["results"] = {}
        self.assertTrue(any("results" in p for p in self.problems(report, sarif)))

    def test_identity_mismatch_and_duplicates(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["properties"]["tacsCandidateId"] = "other"
        self.assertTrue(any("identity coverage" in p or "not in the canonical" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][1]["properties"]["tacsCandidateId"] = candidates[0]["candidate_id"]
        self.assertTrue(any("duplicate" in p for p in self.problems(report, sarif)))

    def test_exchanged_locations_and_wrong_file_or_line(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        first = sarif["runs"][0]["results"][0]["locations"]
        second = sarif["runs"][0]["results"][1]["locations"]
        sarif["runs"][0]["results"][0]["locations"] = second
        sarif["runs"][0]["results"][1]["locations"] = first
        self.assertTrue(any("does not match" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/other.c"
        self.assertTrue(any("source path" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = 13
        self.assertTrue(any("start line" in p for p in self.problems(report, sarif)))

    def test_wrong_rule_and_encoded_uri(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][2]["ruleId"] = "TACS-RULE-9999"
        self.assertTrue(any("rule identity" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates, uri_for=lambda c, uri: uri.replace("session.c", "session%2Ec"))
        # %2E decodes to '.' which is a path segment character, not a separator; session%2Ec is one name.
        # Use encoding of a slash-free file that still decodes to session.c: s%65ssion.c is session.c
        sarif = make_sarif(candidates, uri_for=lambda c, uri: uri.replace("session.c", "s%65ssion.c"))
        self.assertEqual(self.problems(report, sarif), [])

    def test_unsafe_uri_is_not_echoed(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        secret = "src/../SECRET_PATH_TOKEN"
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = secret
        problems = self.problems(report, sarif)
        self.assertTrue(problems)
        self.assertNotIn("SECRET_PATH_TOKEN", " ".join(problems))

    def test_symlink_rejected(self):
        link = self.root / "src" / "linked.c"
        try:
            link.symlink_to(self.root / "src" / "session.c")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unsupported")
        candidates = demo_candidates()
        candidates[0]["file"] = "linked.c"
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        self.assertTrue(any("symlink" in p for p in self.problems(report, sarif)))

    def test_qualification_and_status(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["message"]["text"] = "Please request human review."
        self.assertTrue(any("review qualification" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["level"] = "error"
        self.assertTrue(any("severity" in p for p in self.problems(report, sarif)))
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["properties"]["tacsAssessmentAvailability"] = "associated"
        self.assertTrue(any("assessment availability" in p for p in self.problems(report, sarif)))
        sarif = make_sarif([])
        sarif["runs"][0]["properties"]["tacsQualifications"] = ["not the contract"]
        report = make_report_for([])
        report["findings"] = []
        report["meta"]["candidate_summary"].update(total=0, grouped=0, ungrouped=0, functions_with_candidates=0, findings=0)
        report["meta"]["assessment_summary"]["findings"] = 0
        self.assertTrue(any("qualification" in p for p in self.problems(report, sarif)))

    def test_missing_report_and_missing_sarif_are_not_zero_results(self):
        missing_report = self.root / "missing-report.json"
        missing_sarif = self.root / "missing.sarif"
        present_report = self.root / "report.json"
        present_sarif = self.root / "findings.sarif"
        candidates = demo_candidates()
        present_report.write_text(json.dumps(make_report_for(candidates)), encoding="utf-8")
        present_sarif.write_text(json.dumps(make_sarif(candidates)), encoding="utf-8")
        for report, sarif, marker in (
            (missing_report, present_sarif, "cannot read report"),
            (present_report, missing_sarif, "cannot read SARIF"),
        ):
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = tacs_report.main(
                    [
                        "validate-sarif",
                        "--report",
                        str(report),
                        "--sarif",
                        str(sarif),
                        "--checkout-root",
                        str(self.root),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn(marker, err.getvalue())
            self.assertNotIn("SARIF valid: 0", err.getvalue())

    def test_bad_uri_and_out_of_range_line(self):
        candidates = demo_candidates()
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/../etc/passwd"
        self.assertTrue(self.problems(report, sarif))
        candidates = demo_candidates()
        candidates[0]["line"] = 999
        report = make_report_for(candidates)
        sarif = make_sarif(candidates)
        self.assertTrue(any("past the end" in p or "start line" in p for p in self.problems(report, sarif)))


class SarifFinalizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        (self.repo / ".tacs").mkdir(parents=True)
        (self.repo / "src").mkdir()
        (self.repo / "src" / "session.c").write_text(
            "\n".join(f"line{i}" for i in range(1, 30)) + "\n", encoding="utf-8"
        )
        self.config = self.repo / ".tacs" / "target.env_config.json"
        self.config.write_text(json.dumps(base.CONFIG, indent=2) + "\n", encoding="utf-8")
        self.rules = root / "rules.json"
        self.rules.write_text('{"rules": []}\n', encoding="utf-8")
        self.candidates = demo_candidates()
        self.report_path = root / "out" / "findings.json"
        self.report_path.parent.mkdir()
        self.report_path.write_text(json.dumps(make_report_for(self.candidates)), encoding="utf-8")
        self.sarif_path = root / "out" / "findings.sarif"
        self.sarif_path.write_text(json.dumps(make_sarif(self.candidates)), encoding="utf-8")
        self.artifact = root / "artifact"
        self.summary = root / "summary.md"
        identity = tacs_report.verify_install(
            REVISION, base.FakeDist(direct_url=base.direct_url(commit=REVISION))
        )
        patches = [
            mock.patch.object(tacs_report, "verify_install", return_value=identity),
            mock.patch.object(tacs_report, "packaged_rules_path", return_value=self.rules),
        ]
        if base.ENV_SCHEMA is None:
            patches.append(mock.patch.object(tacs_report, "packaged_env_schema", return_value={}))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_finalize(self, **overrides):
        args = {
            "report": str(self.report_path),
            "sarif": str(self.sarif_path),
            "env-config": ".tacs/target.env_config.json",
            "scan-root": "src",
            "expected-tacs-revision": REVISION,
            "repository": "y2038-com/tacs-ci-demo",
            "checkout-sha": CHECKOUT,
            "checkout-root": str(self.repo),
            "event-name": "push",
            "min-risk": "medium",
            "artifact-name": "tacs-sarif-results",
            "artifact-dir": str(self.artifact),
            "summary-out": str(self.summary),
            "pr-head-sha": "",
        }
        args.update(overrides)
        argv = ["finalize-sarif"]
        for key, value in args.items():
            argv.extend([f"--{key}", value])
        previous = os.getcwd()
        os.chdir(self.repo)
        try:
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = tacs_report.main(argv)
        finally:
            os.chdir(previous)
        return code, err.getvalue()

    def test_finalize_sarif_artifact(self):
        code, err = self.run_finalize()
        self.assertEqual(code, 0, err)
        self.assertEqual(
            sorted(p.name for p in self.artifact.iterdir()),
            sorted(tacs_report.SARIF_ARTIFACT_FILES),
        )
        provenance = json.loads((self.artifact / "provenance.json").read_text())
        self.assertEqual(provenance["sarif"]["analysis_category"], CATEGORY)
        self.assertEqual(
            provenance["evidence"]["sarif"]["sha256"],
            hashlib.sha256(self.sarif_path.read_bytes()).hexdigest(),
        )
        tacs_report.verify_sarif_artifact(self.artifact)
        text = self.summary.read_text()
        self.assertIn("SARIF code-scanning pilot", text)
        self.assertIn("Analysis category", text)
        self.assertIn("ilp32", text)
        self.assertIn("signed", text)

    def test_verify_rejects_wrong_digest(self):
        self.assertEqual(self.run_finalize()[0], 0)
        (self.artifact / "findings.sarif").write_text("{}\n", encoding="utf-8")
        with self.assertRaises(tacs_report.CheckError):
            tacs_report.verify_sarif_artifact(self.artifact)

    def test_verify_rejects_extra_file(self):
        self.assertEqual(self.run_finalize()[0], 0)
        (self.artifact / "extra.txt").write_text("x", encoding="utf-8")
        with self.assertRaises(tacs_report.CheckError):
            tacs_report.verify_sarif_artifact(self.artifact)

    def test_wrong_revision_rejected_by_verify_flags(self):
        self.assertEqual(self.run_finalize()[0], 0)
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(err):
            code = tacs_report.main(
                [
                    "verify-sarif-artifact",
                    "--artifact-dir",
                    str(self.artifact),
                    "--expected-tacs-revision",
                    "b" * 40,
                ]
            )
        self.assertEqual(code, 1)
        self.assertIn("TACS revision", err.getvalue())

    def test_phase1b_verify_artifact_still_three_files(self):
        # Ensure Phase 1B contract helper remains strict about three files.
        self.assertEqual(self.run_finalize()[0], 0)
        with self.assertRaises(tacs_report.CheckError):
            tacs_report.verify_artifact(self.artifact)


if __name__ == "__main__":
    unittest.main()
