# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Y2038.com LLC
"""Tests for .github/scripts/tacs_report.py using synthetic data."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HELPER = Path(__file__).resolve().parents[1] / ".github" / "scripts" / "tacs_report.py"
_spec = importlib.util.spec_from_file_location("tacs_report", HELPER)
tacs_report = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tacs_report)

REVISION = "9ca6e740eba5a07e1a9ca69678c919790584819a"
CHECKOUT = "a" * 40
PR_HEAD = "b" * 40
SNIPPET = "SNIPPET_MARKER rec->timestamp = (int32_t)now;"

CONFIG = {
    "hardware_model": "ILP32",
    "time_t_size_bits": 32,
    "time_t_signed": "signed",
    "time64_functions_available": None,
    "d_time_bits_supported": None,
    "d_time_bits_setting": "unknown",
    "c_library": "other",
    "c_library_other_text": "synthetic test target",
    "notes": "Synthetic configuration for helper tests.",
    "scenario_hint": "ILP32-32bit-signed-time64_unknown",
    "mitigation_path": "upgrade_env",
}

try:
    ENV_SCHEMA = tacs_report.packaged_env_schema()
except ModuleNotFoundError:
    ENV_SCHEMA = None


def make_report(candidates: int = 3, findings: int = 2, grouped: int | None = None) -> dict:
    grouped = candidates if grouped is None else grouped
    risks = ["high", "medium", "low"]
    return {
        "schema_version": "1.3",
        "meta": {
            "root": "src",
            "rules_path": "tacs/rules/y2038_sample_rules.json",
            "model": "none",
            "llm_provider": "none",
            "reasoning_effort": None,
            "analysis_status": "not_requested",
            "environment_config": {**CONFIG, "config_id": "ilp32_signed_32bit"},
            "metrics": {"total_files": 4, "total_lines": 120},
            "candidate_summary": {
                "total": candidates,
                "grouped": grouped,
                "ungrouped": candidates - grouped,
                "functions_with_candidates": findings,
                "findings": findings,
            },
            "assessment_summary": {
                "total": 0,
                "completed": 0,
                "yes": 0,
                "no": 0,
                "abstain": 0,
                "analysis_errors": 0,
                "not_requested": 0,
                "findings": findings,
            },
        },
        "candidates": [
            {"candidate_id": f"c{i}", "risk": risks[i % 3], "one_line_snippet": SNIPPET}
            for i in range(candidates)
        ],
        "assessments": [],
        "findings": [
            {
                "file": "event_log.c",
                "y2038_issue": "abstain",
                "y2106_issue": None,
                "confidence": 0.0,
                "issues": [],
                "io_category": "file",
                "migration_risk_type": "persistence",
                "source_snippet": SNIPPET,
            }
            for _ in range(findings)
        ],
    }


def problems(report, config=CONFIG, scan_root="src"):
    return tacs_report.report_problems(report, config, scan_root=scan_root)


class FakeDist:
    def __init__(self, name="time-assurance-code-scanner", version="0.2.0", direct_url=None):
        self.metadata = {"Name": name}
        self.version = version
        self._direct_url = direct_url

    def read_text(self, filename):
        return self._direct_url if filename == "direct_url.json" else None


def direct_url(url=tacs_report.OFFICIAL_SOURCE_URL, vcs="git", commit=REVISION) -> str:
    return json.dumps(
        {"url": url, "vcs_info": {"vcs": vcs, "commit_id": commit, "requested_revision": commit}}
    )


class ReportValidationTests(unittest.TestCase):
    def test_valid_report_with_candidates(self):
        self.assertEqual(problems(make_report()), [])

    def test_valid_zero_candidate_report(self):
        self.assertEqual(problems(make_report(candidates=0, findings=0)), [])

    def test_ungrouped_candidates_are_accepted(self):
        self.assertEqual(problems(make_report(candidates=3, grouped=2)), [])

    def test_report_must_be_object(self):
        self.assertEqual(problems([]), ["report must be a JSON object"])

    def test_missing_or_malformed_collections(self):
        for key in ("candidates", "assessments", "findings"):
            for value in (None, {}, "x"):
                report = make_report()
                if value is None:
                    del report[key]
                else:
                    report[key] = value
                with self.subTest(key=key, value=value):
                    self.assertIn(f"{key} must be a JSON array", problems(report))

    def test_meta_must_be_object(self):
        report = make_report()
        report["meta"] = []
        self.assertIn("meta must be a JSON object", problems(report))

    def test_invalid_row_shapes(self):
        for key in ("candidates", "findings"):
            report = make_report()
            report[key][0] = "not an object"
            with self.subTest(key=key):
                self.assertEqual(problems(report), [f"{key}[0] must be a JSON object"])

    def test_schema_version(self):
        for value in ("1.2", 1.3, None):
            report = make_report()
            report["schema_version"] = value
            with self.subTest(value=value):
                self.assertTrue(any("schema_version" in p for p in problems(report)))

    def test_non_deterministic_provider_or_model(self):
        for key, value in (("llm_provider", "openai"), ("model", "gpt-x"), ("model", None)):
            report = make_report()
            report["meta"][key] = value
            with self.subTest(key=key, value=value):
                self.assertTrue(any("--llm none" in p for p in problems(report)))

    def test_analysis_status_and_reasoning_effort(self):
        report = make_report()
        report["meta"]["analysis_status"] = "completed"
        self.assertTrue(any("analysis_status" in p for p in problems(report)))
        report = make_report()
        report["meta"]["reasoning_effort"] = "high"
        self.assertTrue(any("reasoning_effort" in p for p in problems(report)))
        report = make_report()
        del report["meta"]["reasoning_effort"]
        self.assertTrue(any("reasoning_effort" in p for p in problems(report)))

    def test_unexpected_assessments(self):
        report = make_report()
        report["assessments"] = [{"function_id": "f"}]
        self.assertTrue(any("assessments has 1" in p for p in problems(report)))

    def test_inconsistent_candidate_counts(self):
        cases = {
            "total": 99,
            "findings": 99,
            "grouped": 1,
        }
        for key, value in cases.items():
            report = make_report()
            report["meta"]["candidate_summary"][key] = value
            with self.subTest(key=key):
                self.assertNotEqual(problems(report), [])

    def test_counts_reject_booleans_negatives_and_strings(self):
        for value in (True, False, -1, "3", 3.0, None):
            report = make_report(candidates=1, findings=1)
            report["meta"]["candidate_summary"]["total"] = value
            with self.subTest(value=value):
                self.assertTrue(any("candidate_summary.total" in p for p in problems(report)))

    def test_nonzero_assessment_counts(self):
        for key in tacs_report.ASSESSMENT_COUNT_KEYS:
            report = make_report()
            report["meta"]["assessment_summary"][key] = 1
            with self.subTest(key=key):
                self.assertTrue(any(f"assessment_summary.{key}" in p for p in problems(report)))
        report = make_report()
        report["meta"]["assessment_summary"]["findings"] = 0
        self.assertTrue(any("assessment_summary.findings" in p for p in problems(report)))

    def test_missing_summary_objects(self):
        for key in ("candidate_summary", "assessment_summary", "metrics"):
            report = make_report()
            del report["meta"][key]
            with self.subTest(key=key):
                self.assertIn(f"meta.{key} must be a JSON object", problems(report))

    def test_metrics_used_by_summary(self):
        report = make_report()
        report["meta"]["metrics"]["total_lines"] = True
        self.assertTrue(any("metrics.total_lines" in p for p in problems(report)))

    def test_candidate_risk_values(self):
        report = make_report()
        report["candidates"][0]["risk"] = "critical"
        self.assertTrue(any("candidates[0].risk" in p for p in problems(report)))

    def test_model_verdicts_and_confidence(self):
        cases = [
            ("y2038_issue", "yes"),
            ("y2038_issue", None),
            ("y2106_issue", "no"),
            ("confidence", 0.9),
            ("confidence", False),
            ("confidence", "0"),
            ("issues", [{"kind": "overflow"}]),
        ]
        for key, value in cases:
            report = make_report()
            report["findings"][0][key] = value
            with self.subTest(key=key, value=value):
                self.assertTrue(any(f"findings[0].{key}" in p for p in problems(report)))

    def test_issue_type_must_be_null_absent_or_abstain(self):
        for value in (None, "abstain"):
            report = make_report()
            report["findings"][0]["issue_type"] = value
            with self.subTest(value=value):
                self.assertEqual(problems(report), [])
        for value in ("overflow", "", 0, False):
            report = make_report()
            report["findings"][0]["issue_type"] = value
            with self.subTest(value=value):
                self.assertTrue(any("findings[0].issue_type" in p for p in problems(report)))

    def test_issues_must_be_empty_array_or_absent(self):
        for value in (None, {}, "", 0, False, [None]):
            report = make_report()
            report["findings"][0]["issues"] = value
            with self.subTest(value=value):
                self.assertIn(
                    "findings[0].issues must be an empty array or absent", problems(report)
                )

    def test_functions_with_candidates_bounded_by_grouped(self):
        report = make_report(candidates=3, findings=2, grouped=2)
        report["meta"]["candidate_summary"]["functions_with_candidates"] = 2
        self.assertEqual(problems(report), [])
        report["meta"]["candidate_summary"]["functions_with_candidates"] = 3
        self.assertTrue(
            any("functions_with_candidates exceeds grouped" in p for p in problems(report))
        )

    def test_deterministic_io_and_migration_metadata_accepted(self):
        report = make_report()
        report["findings"][0].update(
            io_category="file",
            io_function="fwrite",
            migration_risk_type="persistence",
            migration_severity="high",
            persistence_impact="on-disk format",
        )
        self.assertEqual(problems(report), [])

    def test_absent_optional_finding_fields_and_integer_zero(self):
        report = make_report()
        del report["findings"][0]["y2106_issue"]
        del report["findings"][0]["issues"]
        report["findings"][0]["confidence"] = 0
        report["findings"][1]["y2106_issue"] = "abstain"
        self.assertEqual(problems(report), [])

    def test_scan_root_and_rules_path(self):
        self.assertTrue(any("meta.root" in p for p in problems(make_report(), scan_root="lib")))
        report = make_report()
        report["meta"]["rules_path"] = "my_rules.json"
        self.assertTrue(any("meta.rules_path" in p for p in problems(report)))

    def test_target_configuration_mismatch(self):
        report = make_report()
        report["meta"]["environment_config"]["time_t_size_bits"] = 64
        self.assertIn("meta.environment_config does not match the target config", problems(report))
        report = make_report()
        report["meta"]["environment_config"]["extra"] = 1
        self.assertIn("meta.environment_config does not match the target config", problems(report))
        report = make_report()
        report["meta"]["environment_config"]["time_t_size_bits"] = 32.0
        self.assertIn("meta.environment_config does not match the target config", problems(report))
        report = make_report()
        report["meta"]["environment_config"]["config_id"] = "lp64_signed_64bit"
        self.assertTrue(any("config_id" in p for p in problems(report)))

    def test_nonstandard_json_constants_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "findings.json"
            for constant in ("NaN", "Infinity", "-Infinity"):
                path.write_text(f'{{"confidence": {constant}}}', encoding="utf-8")
                with self.subTest(constant=constant), self.assertRaises(tacs_report.CheckError):
                    tacs_report.load_json_object(path, "report")


@unittest.skipIf(ENV_SCHEMA is None, "TACS (envui schema) is not installed")
class EnvironmentConfigTests(unittest.TestCase):
    def test_valid_config(self):
        self.assertEqual(tacs_report.env_config_problems(CONFIG, ENV_SCHEMA), [])

    def test_invalid_configs(self):
        cases = {
            "mitigation_path": None,
            "time_t_size_bits": 16,
            "hardware_model": "PDP11",
        }
        for key, value in cases.items():
            config = {**CONFIG, key: value}
            with self.subTest(key=key):
                found = tacs_report.env_config_problems(config, ENV_SCHEMA)
                self.assertTrue(any(f"$.{key}" in p for p in found), found)

    def test_non_object_config_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "env.json"
            path.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(tacs_report.CheckError):
                tacs_report.validate_env_file(path, ENV_SCHEMA)


class InstallVerificationTests(unittest.TestCase):
    def test_matching_installation(self):
        identity = tacs_report.verify_install(REVISION, FakeDist(direct_url=direct_url()))
        self.assertEqual(identity["installed_revision"], REVISION)
        self.assertEqual(identity["requested_revision"], REVISION)
        self.assertEqual(identity["source_url"], tacs_report.OFFICIAL_SOURCE_URL)
        self.assertEqual(identity["version"], "0.2.0")

    def assert_rejected(self, dist, expected=REVISION, fragment=""):
        with self.assertRaises(tacs_report.CheckError) as caught:
            tacs_report.verify_install(expected, dist)
        self.assertIn(fragment, str(caught.exception))
        return str(caught.exception)

    def test_missing_direct_url(self):
        self.assert_rejected(FakeDist(direct_url=None), fragment="direct_url.json is missing")

    def test_local_directory_install(self):
        dist = FakeDist(direct_url=json.dumps({"url": "file:///tmp/tacs", "dir_info": {}}))
        self.assert_rejected(dist, fragment="not a Git installation")

    def test_wrong_commit(self):
        self.assert_rejected(FakeDist(direct_url=direct_url(commit="c" * 40)), fragment="commit")

    def test_wrong_source_url(self):
        url = "https://github.com/someone/fork.git"
        message = self.assert_rejected(
            FakeDist(direct_url=direct_url(url=url)),
            fragment="source URL does not match the expected official repository",
        )
        self.assertNotIn("someone", message)

    def test_wrong_vcs(self):
        message = self.assert_rejected(
            FakeDist(direct_url=direct_url(vcs="SYNTHETIC_VCS_VALUE")),
            fragment="not installed from Git",
        )
        self.assertNotIn("SYNTHETIC_VCS_VALUE", message)

    def test_unexpected_source_urls_are_never_printed(self):
        official = "github.com/y2038-com/time_assurance_code_scanner.git"
        urls = {
            "userinfo": f"https://SYNTH_USER:SYNTH_SECRET_1@{official}",
            "query": f"https://{official}?access_token=SYNTH_SECRET_2",
            "fragment": f"https://{official}#SYNTH_SECRET_3",
            "malformed": "https://[SYNTH_SECRET_4/%zz?\x00 bad url",
            "non-string": {"nested": "SYNTH_SECRET_5"},
        }
        for label, url in urls.items():
            with self.subTest(label=label):
                message = self.assert_rejected(
                    FakeDist(direct_url=direct_url(url=url)),
                    fragment="source URL does not match the expected official repository",
                )
                self.assertNotIn("SYNTH_", message)
                self.assertNotIn("@", message)
                self.assertNotIn("?", message)
                self.assertNotIn("#", message)

    def test_untrusted_metadata_values_are_never_printed(self):
        message = self.assert_rejected(
            FakeDist(direct_url=direct_url(commit="SYNTH_SECRET_COMMIT")),
            fragment="installed commit is not a full commit SHA",
        )
        self.assertNotIn("SYNTH_SECRET_COMMIT", message)
        message = self.assert_rejected(
            FakeDist(name="SYNTH_SECRET_NAME", direct_url=direct_url()),
            fragment="installed distribution name is not time-assurance-code-scanner",
        )
        self.assertNotIn("SYNTH_SECRET_NAME", message)
        message = self.assert_rejected(
            FakeDist(direct_url='{"url": "SYNTH_SECRET_JSON"'), fragment="not valid JSON"
        )
        self.assertNotIn("SYNTH_SECRET_JSON", message)

    def test_wrong_distribution_and_missing_version(self):
        self.assert_rejected(
            FakeDist(name="other", direct_url=direct_url()), fragment="name is not"
        )
        self.assert_rejected(FakeDist(version="", direct_url=direct_url()), fragment="no version")

    def test_expected_revision_format(self):
        for value in ("", "9ca6e74", REVISION.upper(), REVISION + "0", "main"):
            with self.subTest(value=value):
                self.assert_rejected(FakeDist(direct_url=direct_url()), value, "full 40-character")


class InvocationTests(unittest.TestCase):
    def check(self, **overrides):
        values = {
            "repository": "y2038-com/tacs-ci-demo",
            "checkout_sha": CHECKOUT,
            "pr_head_sha": "",
            "event_name": "push",
            "min_risk": "medium",
        }
        values.update(overrides)
        return tacs_report.invocation_problems(**values)

    def test_push_and_manual(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(event_name="workflow_dispatch"), [])

    def test_pull_request_requires_head(self):
        self.assertEqual(self.check(event_name="pull_request", pr_head_sha=PR_HEAD), [])
        self.assertNotEqual(self.check(event_name="pull_request"), [])
        self.assertNotEqual(self.check(event_name="pull_request", pr_head_sha="abc"), [])

    def test_push_and_manual_reject_head(self):
        for event in ("push", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertNotEqual(self.check(event_name=event, pr_head_sha=PR_HEAD), [])

    def test_rejects_bad_values(self):
        self.assertNotEqual(self.check(checkout_sha="abc123"), [])
        self.assertNotEqual(self.check(event_name="pull_request_target", pr_head_sha=PR_HEAD), [])
        self.assertNotEqual(self.check(min_risk="critical"), [])
        self.assertNotEqual(self.check(repository="no-slash"), [])

    def test_portable_path(self):
        self.assertEqual(tacs_report.portable_path(Path(".tacs/x.json")), ".tacs/x.json")
        for bad in ("/etc/x.json", "../x.json"):
            with self.subTest(bad=bad), self.assertRaises(tacs_report.CheckError):
                tacs_report.portable_path(Path(bad))


class SummaryTests(unittest.TestCase):
    def provenance(self, event="push", head=None):
        identity = tacs_report.verify_install(REVISION, FakeDist(direct_url=direct_url()))
        return tacs_report.build_provenance(
            tacs=identity,
            report=make_report(),
            report_sha256="0" * 64,
            env_source_path=".tacs/target.env_config.json",
            env_sha256="1" * 64,
            rules_sha256="2" * 64,
            repository="y2038-com/tacs-ci-demo",
            checkout_sha=CHECKOUT,
            pr_head_sha=head or "",
            event_name=event,
            min_risk="medium",
        )

    def test_summary_counts_and_qualifications(self):
        report = make_report(candidates=3, findings=2)
        text = tacs_report.render_summary(report, self.provenance(), "tacs-scan-1-1")
        self.assertIn("| Deterministic candidates | 3 |", text)
        self.assertIn("| Candidates by rule risk | high: 1, medium: 1, low: 1 |", text)
        self.assertIn("| Retained compatibility findings | 2 |", text)
        self.assertIn("| Model assessments | 0 |", text)
        self.assertIn("| Files / lines scanned | 4 / 120 |", text)
        self.assertIn(f"| TACS installed revision (verified) | {REVISION} |", text)
        self.assertIn("| Pull request head revision | not applicable |", text)
        for sentence in tacs_report.QUALIFICATIONS:
            self.assertIn(f"\n{sentence}\n", text)

    def test_zero_candidate_summary(self):
        report = make_report(candidates=0, findings=0)
        text = tacs_report.render_summary(report, self.provenance(), "a")
        self.assertIn("| Deterministic candidates | 0 |", text)
        self.assertIn("| Candidates by rule risk | none |", text)

    def test_summary_excludes_source_snippets(self):
        text = tacs_report.render_summary(make_report(), self.provenance(), "a")
        self.assertNotIn("SNIPPET_MARKER", text)
        self.assertNotIn("int32_t", text)

    def test_pull_request_provenance(self):
        provenance = self.provenance(event="pull_request", head=PR_HEAD)
        self.assertEqual(provenance["consumer"]["pull_request_head_revision"], PR_HEAD)
        self.assertEqual(provenance["consumer"]["checkout_revision"], CHECKOUT)
        self.assertIsNone(self.provenance()["consumer"]["pull_request_head_revision"])
        text = json.dumps(provenance)
        self.assertNotIn("/tmp", text)
        self.assertNotIn("/home", text)

    def test_markdown_cell_escaping(self):
        self.assertEqual(tacs_report.md_cell("a|b\nc"), "a\\|b c")
        self.assertEqual(tacs_report.md_cell("<img>"), "&lt;img&gt;")
        self.assertEqual(tacs_report.md_cell("x_y*z`"), "x\\_y\\*z\\`")
        self.assertEqual(tacs_report.md_cell(None), "")


class FinalizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.repo = root / "repo"
        (self.repo / ".tacs").mkdir(parents=True)
        self.config = self.repo / ".tacs" / "target.env_config.json"
        self.config.write_text(json.dumps(CONFIG, indent=2) + "\n", encoding="utf-8")
        self.rules = root / "rules.json"
        self.rules.write_text('{"rules": []}\n', encoding="utf-8")
        self.report_path = root / "out" / "findings.json"
        self.report_path.parent.mkdir()
        self.report_path.write_text(json.dumps(make_report()), encoding="utf-8")
        self.artifact = root / "artifact"
        self.summary = root / "summary.md"
        identity = tacs_report.verify_install(REVISION, FakeDist(direct_url=direct_url()))
        patches = [
            mock.patch.object(tacs_report, "verify_install", return_value=identity),
            mock.patch.object(tacs_report, "packaged_rules_path", return_value=self.rules),
        ]
        if ENV_SCHEMA is None:
            patches.append(mock.patch.object(tacs_report, "packaged_env_schema", return_value={}))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def run_finalize(self, *extra):
        args = [
            "finalize",
            "--report", str(self.report_path),
            "--env-config", ".tacs/target.env_config.json",
            "--scan-root", "src",
            "--expected-tacs-revision", REVISION,
            "--repository", "y2038-com/tacs-ci-demo",
            "--checkout-sha", CHECKOUT,
            "--event-name", "push",
            "--min-risk", "medium",
            "--artifact-name", "tacs-scan-1-1",
            "--artifact-dir", str(self.artifact),
            "--summary-out", str(self.summary),
        ]  # fmt: skip
        args += list(extra) or ["--pr-head-sha", ""]
        previous = os.getcwd()
        os.chdir(self.repo)
        try:
            err = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = tacs_report.main(args)
        finally:
            os.chdir(previous)
        return code, err.getvalue()

    def test_finalize_assembles_verified_artifact(self):
        code, err = self.run_finalize()
        self.assertEqual(code, 0, err)
        self.assertEqual(sorted(p.name for p in self.artifact.iterdir()),
                         sorted(tacs_report.ARTIFACT_FILES))  # fmt: skip
        self.assertEqual(
            (self.artifact / "findings.json").read_bytes(), self.report_path.read_bytes()
        )
        self.assertEqual((self.artifact / "env_config.json").read_bytes(), self.config.read_bytes())
        provenance = json.loads((self.artifact / "provenance.json").read_text())
        evidence = provenance["evidence"]
        self.assertEqual(
            evidence["report"]["sha256"],
            hashlib.sha256(self.report_path.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            evidence["environment_config"]["sha256"],
            hashlib.sha256(self.config.read_bytes()).hexdigest(),
        )
        self.assertEqual(
            evidence["rules"],
            {
                "path": "tacs/rules/y2038_sample_rules.json",
                "sha256": hashlib.sha256(self.rules.read_bytes()).hexdigest(),
            },
        )
        self.assertEqual(
            evidence["environment_config"]["source_path"], ".tacs/target.env_config.json"
        )
        self.assertEqual(provenance["scan"]["min_risk"], "medium")
        self.assertIn("Deterministic candidates | 3", self.summary.read_text())

    def test_finalize_rejects_tampered_report(self):
        report = make_report()
        report["meta"]["candidate_summary"]["total"] = 7
        self.report_path.write_text(json.dumps(report), encoding="utf-8")
        code, err = self.run_finalize()
        self.assertEqual(code, 1)
        self.assertIn("candidate_summary.total", err)
        self.assertFalse(self.artifact.exists())

    def test_finalize_rejects_push_with_pr_head(self):
        code, err = self.run_finalize("--pr-head-sha", PR_HEAD)
        self.assertEqual(code, 1)
        self.assertIn("must not record a pull request head", err)

    def test_verify_artifact_detects_changes(self):
        self.assertEqual(self.run_finalize()[0], 0)
        original = (self.artifact / "findings.json").read_bytes()
        (self.artifact / "findings.json").write_bytes(original + b" ")
        with self.assertRaises(tacs_report.CheckError):
            tacs_report.verify_artifact(self.artifact)
        (self.artifact / "findings.json").write_bytes(original)
        tacs_report.verify_artifact(self.artifact)
        (self.artifact / "scan.log").write_text("x")
        with self.assertRaises(tacs_report.CheckError):
            tacs_report.verify_artifact(self.artifact)

    def finalize_and_load(self):
        self.assertEqual(self.run_finalize()[0], 0)
        provenance_path = self.artifact / "provenance.json"
        return provenance_path, json.loads(provenance_path.read_text())

    def assert_artifact_rejected(self, fragment):
        with self.assertRaises(tacs_report.CheckError) as caught:
            tacs_report.verify_artifact(self.artifact)
        self.assertIn(fragment, str(caught.exception))

    def test_verify_artifact_rejects_swapped_evidence_files(self):
        path, provenance = self.finalize_and_load()
        evidence = provenance["evidence"]
        report, env = evidence["report"], evidence["environment_config"]
        report["file"], env["file"] = env["file"], report["file"]
        report["sha256"], env["sha256"] = env["sha256"], report["sha256"]
        path.write_text(json.dumps(provenance), encoding="utf-8")
        self.assert_artifact_rejected("evidence.report.file must be findings.json")
        self.assert_artifact_rejected("evidence.environment_config.file must be env_config.json")

    def test_verify_artifact_rejects_both_entries_naming_one_file(self):
        path, provenance = self.finalize_and_load()
        evidence = provenance["evidence"]
        evidence["environment_config"]["file"] = "findings.json"
        evidence["environment_config"]["sha256"] = evidence["report"]["sha256"]
        path.write_text(json.dumps(provenance), encoding="utf-8")
        self.assert_artifact_rejected("evidence.environment_config.file must be env_config.json")

    def test_verify_artifact_rejects_directory_entry(self):
        self.finalize_and_load()
        (self.artifact / "env_config.json").unlink()
        (self.artifact / "env_config.json").mkdir()
        self.assert_artifact_rejected("must be regular files: env_config.json")

    def test_verify_artifact_rejects_symlink_entry(self):
        self.finalize_and_load()
        target = Path(self.tmp.name) / "outside.json"
        shutil.copyfile(self.artifact / "findings.json", target)
        (self.artifact / "findings.json").unlink()
        try:
            (self.artifact / "findings.json").symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symbolic links unsupported: {exc}")
        self.assert_artifact_rejected("must be regular files: findings.json")

    def test_sha256_file(self):
        path = Path(self.tmp.name) / "data.bin"
        path.write_bytes(b"abc")
        self.assertEqual(
            tacs_report.sha256_file(path),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )

    def test_report_object_is_not_modified(self):
        report = make_report()
        before = copy.deepcopy(report)
        problems(report)
        self.assertEqual(report, before)


if __name__ == "__main__":
    unittest.main()
