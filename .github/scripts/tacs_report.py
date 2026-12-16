#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Y2038.com LLC
"""Consumer-side checks for the deterministic TACS scan in GitHub Actions.

verify-install   Check that the installed TACS distribution came from the official
                 repository at the expected commit (PEP 610 direct_url.json).
rules-path       Print the path of the standard rule catalog inside the installed package.
validate-env     Validate a target config against the schema shipped with TACS.
finalize         Check findings.json against the public report contract, then assemble
                 the artifact directory (report, config, provenance) and a job summary.
verify-artifact  Check that the artifact directory holds exactly the expected files and
                 that their digests match provenance.json.

Uses only the standard library, jsonschema (a TACS dependency) and resources distributed
in the installed TACS package. It does not import TACS scanner modules. These checks are
consistency checks on this workflow's own inputs and outputs, not an attestation.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.resources
import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

DIST_NAME = "time-assurance-code-scanner"
OFFICIAL_SOURCE_URL = "https://github.com/y2038-com/time_assurance_code_scanner.git"
EXPECTED_SCHEMA_VERSION = "1.3"
EXPECTED_RULES_PATH = "tacs/rules/y2038_sample_rules.json"
EXPECTED_CONFIG_ID = "ilp32_signed_32bit"
EVENTS = ("pull_request", "push", "workflow_dispatch")
MIN_RISKS = ("low", "medium", "high")
CANDIDATE_RISKS = ("high", "medium", "low")
ARTIFACT_FILES = ("findings.json", "env_config.json", "provenance.json")
EVIDENCE_FILES = {"report": "findings.json", "environment_config": "env_config.json"}
SARIF_ARTIFACT_FILES = (
    "findings.json",
    "env_config.json",
    "provenance.json",
    "findings.sarif",
)
SARIF_EVIDENCE_FILES = {
    "report": "findings.json",
    "environment_config": "env_config.json",
    "sarif": "findings.sarif",
}
DEFAULT_SARIF_CATEGORY = "/tacs/deterministic/ilp32_signed_32bit"
DEFAULT_SARIF_PATH_PREFIX = "src"
SARIF_VERSION = "2.1.0"
FINGERPRINT_PROPERTY = "tacs/v1"
CANDIDATE_SUMMARY_KEYS = ("total", "grouped", "ungrouped", "functions_with_candidates", "findings")
ASSESSMENT_COUNT_KEYS = (
    "total",
    "completed",
    "yes",
    "no",
    "abstain",
    "analysis_errors",
    "not_requested",
)
QUALIFICATIONS = (
    "Findings are candidates for human review, not confirmed defects.",
    "A clean scan does not establish that the code is free of time rollover risks.",
)
MAX_LISTED_PROBLEMS = 20
FULL_SHA = re.compile(r"[0-9a-f]{40}")
REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")


class CheckError(Exception):
    pass


def fail_with(problems: list[str], what: str) -> None:
    if problems:
        shown = problems[:MAX_LISTED_PROBLEMS]
        if len(problems) > len(shown):
            shown.append(f"... and {len(problems) - len(shown)} more")
        raise CheckError(f"{what}: " + "; ".join(shown))


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _reject_constant(name: str) -> None:
    raise ValueError(f"nonstandard JSON constant {name}")


def load_json_object(path: Path, what: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"), parse_constant=_reject_constant)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise CheckError(f"cannot read {what} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise CheckError(f"{what} {path} must hold a JSON object")
    return value


def is_full_sha(value: Any) -> bool:
    return isinstance(value, str) and FULL_SHA.fullmatch(value) is not None


# --- Installed scanner identity -------------------------------------------------------


def verify_install(expected_revision: str, dist: Any = None) -> dict[str, str]:
    """Return the scanner identity, or raise unless it matches ``expected_revision``.

    Diagnostics never echo installation metadata values other than a well-formed commit
    SHA, so unexpected URLs (userinfo, query strings, fragments) are not printed.
    """
    if not is_full_sha(expected_revision):
        raise CheckError("expected TACS revision must be a full 40-character lowercase SHA")
    if dist is None:
        try:
            dist = importlib.metadata.distribution(DIST_NAME)
        except importlib.metadata.PackageNotFoundError as exc:
            raise CheckError(f"{DIST_NAME} is not installed") from exc

    name = dist.metadata["Name"]
    if not isinstance(name, str) or re.sub(r"[-_.]+", "-", name).lower() != DIST_NAME:
        raise CheckError(f"installed distribution name is not {DIST_NAME}")
    version = dist.version
    if not isinstance(version, str) or not version:
        raise CheckError("installed distribution has no version")

    text = dist.read_text("direct_url.json")
    if not text:
        raise CheckError(
            "direct_url.json is missing; TACS was not installed from a Git URL (PEP 610)"
        )
    try:
        direct_url = json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        raise CheckError("direct_url.json is not valid JSON") from exc
    if not isinstance(direct_url, dict):
        raise CheckError("direct_url.json must hold a JSON object")

    vcs_info = direct_url.get("vcs_info")
    problems = []
    if direct_url.get("url") != OFFICIAL_SOURCE_URL:
        problems.append("installed TACS source URL does not match the expected official repository")
    if not isinstance(vcs_info, dict):
        problems.append("direct_url.json has no vcs_info; not a Git installation")
    else:
        if vcs_info.get("vcs") != "git":
            problems.append("installed TACS was not installed from Git")
        commit = vcs_info.get("commit_id")
        if commit != expected_revision:
            shown = commit if is_full_sha(commit) else "not a full commit SHA"
            problems.append(f"installed commit is {shown}, expected {expected_revision}")
    fail_with(problems, "installed TACS does not match the pinned revision")
    return {
        "distribution": DIST_NAME,
        "version": version,
        "source_url": OFFICIAL_SOURCE_URL,
        "requested_revision": expected_revision,
        "installed_revision": vcs_info["commit_id"],
    }


def packaged_rules_path() -> Path:
    path = Path(str(importlib.resources.files("tacs") / "rules" / "y2038_sample_rules.json"))
    if not path.is_file():
        raise CheckError(f"packaged rule catalog not found at {path}")
    return path


def packaged_env_schema() -> dict[str, Any]:
    resource = importlib.resources.files("envui") / "schemas" / "environment.schema.json"
    return json.loads(resource.read_text(encoding="utf-8"))


# --- Target configuration --------------------------------------------------------------


def env_config_problems(config: Any, schema: dict[str, Any]) -> list[str]:
    import jsonschema

    validator = jsonschema.validators.validator_for(schema)(schema)
    return sorted(f"{e.json_path}: {e.message}" for e in validator.iter_errors(config))


def validate_env_file(path: Path, schema: dict[str, Any] | None = None) -> dict[str, Any]:
    config = load_json_object(path, "environment config")
    fail_with(
        env_config_problems(config, schema or packaged_env_schema()),
        "environment config is invalid",
    )
    return config


# --- Canonical report --------------------------------------------------------------------


def _count(container: dict[str, Any], key: str, where: str, problems: list[str]) -> int | None:
    value = container.get(key)
    if type(value) is not int or value < 0:
        problems.append(f"{where}.{key} is {value!r}, expected a nonnegative integer")
        return None
    return value


def _expect_count(
    container: dict[str, Any], key: str, where: str, expected: int, problems: list[str]
) -> None:
    value = _count(container, key, where, problems)
    if value is not None and value != expected:
        problems.append(f"{where}.{key} is {value}, expected {expected}")


def _finding_problems(index: int, finding: dict[str, Any]) -> list[str]:
    where = f"findings[{index}]"
    problems = []
    if finding.get("y2038_issue") != "abstain":
        problems.append(f"{where}.y2038_issue is {finding.get('y2038_issue')!r}")
    for key in ("y2106_issue", "issue_type"):
        if finding.get(key) not in (None, "abstain"):
            problems.append(f"{where}.{key} is {finding.get(key)!r}")
    confidence = finding.get("confidence")
    if type(confidence) not in (int, float) or confidence != 0:
        problems.append(f"{where}.confidence is {confidence!r}, expected 0")
    if "issues" in finding and finding["issues"] != []:
        problems.append(f"{where}.issues must be an empty array or absent")
    return problems


def report_problems(
    report: Any, config: dict[str, Any], *, scan_root: str, config_id: str = EXPECTED_CONFIG_ID
) -> list[str]:
    """Problems that make ``report`` an unexpected deterministic report for this repository."""
    if not isinstance(report, dict):
        return ["report must be a JSON object"]
    meta = report.get("meta")
    arrays = {key: report.get(key) for key in ("candidates", "assessments", "findings")}
    problems = [] if isinstance(meta, dict) else ["meta must be a JSON object"]
    problems += [
        f"{key} must be a JSON array" for key, v in arrays.items() if not isinstance(v, list)
    ]
    if problems:
        return problems
    candidates, assessments, findings = arrays.values()
    for key, rows in (("candidates", candidates), ("findings", findings)):
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                problems.append(f"{key}[{index}] must be a JSON object")
    if problems:
        return problems

    if report.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        problems.append(
            f"schema_version is {report.get('schema_version')!r}, "
            f"expected {EXPECTED_SCHEMA_VERSION!r}"
        )
    if meta.get("llm_provider") != "none" or meta.get("model") != "none":
        problems.append("report was not produced with --llm none (provider/model not 'none')")
    if "reasoning_effort" not in meta or meta["reasoning_effort"] is not None:
        problems.append(f"meta.reasoning_effort is {meta.get('reasoning_effort')!r}, expected null")
    if meta.get("analysis_status") != "not_requested":
        problems.append(
            f"meta.analysis_status is {meta.get('analysis_status')!r}, expected 'not_requested'"
        )
    if assessments:
        problems.append(f"assessments has {len(assessments)} entries; expected none")

    summary = meta.get("candidate_summary")
    if not isinstance(summary, dict):
        problems.append("meta.candidate_summary must be a JSON object")
    else:
        where = "meta.candidate_summary"
        counts = {key: _count(summary, key, where, problems) for key in CANDIDATE_SUMMARY_KEYS}
        if counts["total"] is not None and counts["total"] != len(candidates):
            problems.append(f"{where}.total is {counts['total']}, expected {len(candidates)}")
        if counts["findings"] is not None and counts["findings"] != len(findings):
            problems.append(f"{where}.findings is {counts['findings']}, expected {len(findings)}")
        grouped, ungrouped = counts["grouped"], counts["ungrouped"]
        if grouped is not None and ungrouped is not None and grouped + ungrouped != len(candidates):
            problems.append(f"{where}.grouped + ungrouped does not equal {len(candidates)}")
        functions = counts["functions_with_candidates"]
        if functions is not None and grouped is not None and functions > grouped:
            problems.append(f"{where}.functions_with_candidates exceeds grouped ({grouped})")

    assessment_summary = meta.get("assessment_summary")
    if not isinstance(assessment_summary, dict):
        problems.append("meta.assessment_summary must be a JSON object")
    else:
        where = "meta.assessment_summary"
        for key in ASSESSMENT_COUNT_KEYS:
            _expect_count(assessment_summary, key, where, 0, problems)
        _expect_count(assessment_summary, "findings", where, len(findings), problems)

    metrics = meta.get("metrics")
    if not isinstance(metrics, dict):
        problems.append("meta.metrics must be a JSON object")
    else:
        for key in ("total_files", "total_lines"):
            _count(metrics, key, "meta.metrics", problems)

    for index, candidate in enumerate(candidates):
        if candidate.get("risk") not in CANDIDATE_RISKS:
            problems.append(f"candidates[{index}].risk is {candidate.get('risk')!r}")
    for index, finding in enumerate(findings):
        problems += _finding_problems(index, finding)

    if meta.get("root") != scan_root:
        problems.append(f"meta.root is {meta.get('root')!r}, expected {scan_root!r}")
    if meta.get("rules_path") != EXPECTED_RULES_PATH:
        problems.append(
            f"meta.rules_path is {meta.get('rules_path')!r}, expected {EXPECTED_RULES_PATH!r}"
        )
    reported = meta.get("environment_config")
    if not isinstance(reported, dict):
        problems.append("meta.environment_config must be a JSON object")
    else:
        normalized = {k: v for k, v in reported.items() if k != "config_id"}
        if json.dumps(normalized, sort_keys=True) != json.dumps(config, sort_keys=True):
            problems.append("meta.environment_config does not match the target config")
        if reported.get("config_id") != config_id:
            problems.append(
                f"meta.environment_config.config_id is {reported.get('config_id')!r}, "
                f"expected {config_id!r}"
            )
    return problems


# --- Provenance, artifact and summary ------------------------------------------------------


def invocation_problems(
    *, repository: str, checkout_sha: str, pr_head_sha: str, event_name: str, min_risk: str
) -> list[str]:
    problems = []
    if not REPOSITORY.fullmatch(repository or ""):
        problems.append(f"repository {repository!r} is not in owner/name form")
    if not is_full_sha(checkout_sha):
        problems.append("checkout revision must be a full 40-character lowercase SHA")
    if event_name not in EVENTS:
        problems.append(f"event {event_name!r} is not one of {', '.join(EVENTS)}")
    if event_name == "pull_request" and not is_full_sha(pr_head_sha):
        problems.append("pull_request events require a full pull request head SHA")
    if event_name != "pull_request" and pr_head_sha:
        problems.append(f"{event_name} events must not record a pull request head SHA")
    if min_risk not in MIN_RISKS:
        problems.append(f"minimum risk {min_risk!r} is not one of {', '.join(MIN_RISKS)}")
    return problems


def portable_path(path: Path) -> str:
    posix = PurePosixPath(path.as_posix())
    if posix.is_absolute() or ".." in posix.parts:
        raise CheckError(f"{path} must be a relative path inside the repository")
    return posix.as_posix()


def build_provenance(
    *,
    tacs: dict[str, str],
    report: dict[str, Any],
    report_sha256: str,
    env_source_path: str,
    env_sha256: str,
    rules_sha256: str,
    repository: str,
    checkout_sha: str,
    pr_head_sha: str,
    event_name: str,
    min_risk: str,
) -> dict[str, Any]:
    meta = report["meta"]
    return {
        "description": (
            "Inputs and outputs stated by this workflow run. Not an independent attestation."
        ),
        "tacs": tacs,
        "consumer": {
            "repository": repository,
            "checkout_revision": checkout_sha,
            "pull_request_head_revision": pr_head_sha or None,
            "event_name": event_name,
        },
        "scan": {
            "report_schema_version": report["schema_version"],
            "analysis_mode": "deterministic",
            "llm_provider": meta["llm_provider"],
            "min_risk": min_risk,
            "min_risk_source": "workflow invocation parameter",
            "scan_root": meta["root"],
        },
        "evidence": {
            "rules": {"path": meta["rules_path"], "sha256": rules_sha256},
            "environment_config": {
                "source_path": env_source_path,
                "file": "env_config.json",
                "sha256": env_sha256,
                "config_id": meta["environment_config"]["config_id"],
            },
            "report": {"file": "findings.json", "sha256": report_sha256},
        },
    }


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]|~])")


def md_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    text = " ".join(text.split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def render_summary(report: dict[str, Any], provenance: dict[str, Any], artifact_name: str) -> str:
    meta = report["meta"]
    env = meta["environment_config"]
    metrics = meta["metrics"]
    tacs = provenance["tacs"]
    consumer = provenance["consumer"]
    risks = Counter(candidate["risk"] for candidate in report["candidates"])
    rows = [
        ("TACS version", tacs["version"]),
        ("TACS requested revision", tacs["requested_revision"]),
        ("TACS installed revision (verified)", tacs["installed_revision"]),
        ("Repository", consumer["repository"]),
        ("Checkout revision (scanned)", consumer["checkout_revision"]),
        ("Pull request head revision", consumer["pull_request_head_revision"] or "not applicable"),
        ("Workflow event", consumer["event_name"]),
        ("Scan root", meta["root"]),
        (
            "Target environment",
            f"{env.get('hardware_model')}, {env.get('time_t_size_bits')}-bit "
            f"{env.get('time_t_signed')} time_t ({env.get('config_id')}); synthetic",
        ),
        ("Analysis mode", "deterministic (LLM disabled)"),
        ("Minimum risk setting", provenance["scan"]["min_risk"]),
        ("Files / lines scanned", f"{metrics['total_files']} / {metrics['total_lines']}"),
        ("Deterministic candidates", len(report["candidates"])),
        (
            "Candidates by rule risk",
            ", ".join(f"{risk}: {risks[risk]}" for risk in CANDIDATE_RISKS if risks[risk])
            or "none",
        ),
        ("Functions containing candidates", meta["candidate_summary"]["functions_with_candidates"]),
        ("Retained compatibility findings", len(report["findings"])),
        ("Model assessments", len(report["assessments"])),
        ("Artifact", artifact_name),
    ]
    lines = ["## TACS deterministic scan (informational)", "", "| Item | Value |", "| --- | --- |"]
    lines += [f"| {md_cell(name)} | {md_cell(value)} |" for name, value in rows]
    lines += ["", QUALIFICATIONS[0], "", QUALIFICATIONS[1], ""]
    lines += [
        "The target environment is a synthetic analysis configuration declared by this "
        "repository, not a verified deployed target. The canonical `findings.json` in the "
        "workflow artifact is authoritative.",
        "",
    ]
    return "\n".join(lines)


def copy_exact(source: Path, destination: Path) -> str:
    """Copy bytes and return their SHA-256 after confirming the copy is identical."""
    digest = sha256_file(source)
    shutil.copyfile(source, destination)
    if sha256_file(destination) != digest:
        raise CheckError(f"copy of {source.name} does not match its source")
    return digest


def verify_artifact(artifact_dir: Path) -> dict[str, Any]:
    entries = sorted(artifact_dir.iterdir()) if artifact_dir.is_dir() else []
    present = [p.name for p in entries]
    if present != sorted(ARTIFACT_FILES):
        raise CheckError(
            f"artifact directory holds {present}, expected exactly {sorted(ARTIFACT_FILES)}"
        )
    irregular = [p.name for p in entries if p.is_symlink() or not p.is_file()]
    if irregular:
        raise CheckError(f"artifact entries must be regular files: {', '.join(irregular)}")
    provenance = load_json_object(artifact_dir / "provenance.json", "provenance")
    evidence = provenance.get("evidence")
    if not isinstance(evidence, dict):
        raise CheckError("provenance.json has no evidence section")
    problems = []
    for key, expected_file in EVIDENCE_FILES.items():
        entry = evidence.get(key)
        if not isinstance(entry, dict) or entry.get("file") != expected_file:
            problems.append(f"provenance evidence.{key}.file must be {expected_file}")
        elif sha256_file(artifact_dir / expected_file) != entry.get("sha256"):
            problems.append(f"{expected_file} does not match its provenance digest")
    fail_with(problems, "artifact verification failed")
    return provenance



# --- SARIF pilot helpers ---------------------------------------------------------------------


def _require_object(value: Any, where: str, problems: list[str]) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        problems.append(f"{where} must be a JSON object")
        return None
    return value


def _bounded_problem(message: str) -> str:
    """Return a short diagnostic that does not echo untrusted URI or source text."""
    text = " ".join(message.split())
    return text[:180]


def _decode_artifact_uri(uri: str) -> str:
    from urllib.parse import unquote

    if not isinstance(uri, str) or not uri or len(uri) > 512:
        raise CheckError(_bounded_problem("SARIF artifact URI is not a safe repository-relative path"))
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in uri):
        raise CheckError(_bounded_problem("SARIF artifact URI contains a control character"))
    if uri.startswith("/") or "://" in uri or uri.startswith("\\"):
        raise CheckError(_bounded_problem("SARIF artifact URI is not a safe repository-relative path"))
    # Reject malformed percent-encoding rather than silently repairing it.
    index = 0
    while index < len(uri):
        if uri[index] == "%":
            hex_digits = uri[index + 1 : index + 3]
            if len(hex_digits) != 2 or any(ch not in "0123456789abcdefABCDEF" for ch in hex_digits):
                raise CheckError(_bounded_problem("SARIF artifact URI has malformed percent-encoding"))
            index += 3
            continue
        index += 1
    decoded = unquote(uri)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded):
        raise CheckError(_bounded_problem("SARIF artifact URI decodes to a control character"))
    parts = PurePosixPath(decoded).parts
    if not parts or ".." in parts or "." in parts or parts[0] in ("/", "\\"):
        raise CheckError(_bounded_problem("SARIF artifact URI escapes the repository"))
    if any(part in ("", ".", "..") for part in parts):
        raise CheckError(_bounded_problem("SARIF artifact URI escapes the repository"))
    return PurePosixPath(*parts).as_posix()


def expected_artifact_uri(candidate_file: str, path_prefix: str) -> str:
    """Map a scan-root-relative candidate path to the repository-relative SARIF URI."""
    if not isinstance(candidate_file, str) or not candidate_file:
        raise CheckError(_bounded_problem("candidate file path is missing"))
    relative = PurePosixPath(candidate_file)
    if relative.is_absolute() or ".." in relative.parts or "." in relative.parts:
        raise CheckError(_bounded_problem("candidate file path is not a safe scan-root-relative path"))
    prefix = path_prefix.strip("/")
    if prefix:
        prefix_path = PurePosixPath(prefix)
        if prefix_path.is_absolute() or ".." in prefix_path.parts:
            raise CheckError(_bounded_problem("SARIF path prefix is not a safe relative path"))
        return f"{prefix_path.as_posix()}/{relative.as_posix()}"
    return relative.as_posix()


def expected_sarif_rule_id(candidate: dict[str, Any]) -> str | None:
    """Documented public mapping: catalog rule_id, otherwise TACS-DISC-<discovery_method>."""
    rule_id = candidate.get("rule_id")
    if isinstance(rule_id, str) and rule_id:
        return rule_id
    method = candidate.get("discovery_method")
    if isinstance(method, str) and method and all(ch.isalnum() or ch == "_" for ch in method):
        return f"TACS-DISC-{method}"
    return None


def resolve_checkout_file(checkout_root: Path, uri: str) -> Path:
    """Resolve a repository-relative SARIF URI without following symlinks."""
    relative = _decode_artifact_uri(uri)
    root = checkout_root.resolve(strict=True)
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink():
            raise CheckError(_bounded_problem("SARIF artifact URI traverses a symlink"))
        try:
            current.relative_to(root)
        except ValueError as exc:
            raise CheckError(_bounded_problem("SARIF artifact URI resolves outside the checkout")) from exc
    if not current.is_file():
        raise CheckError(_bounded_problem("SARIF artifact URI does not resolve to a regular file"))
    return current


def _run_qualification_problems(run: dict[str, Any]) -> list[str]:
    """Both established qualifications are guaranteed at run level, including zero results."""
    problems: list[str] = []
    props = run.get("properties")
    if not isinstance(props, dict):
        problems.append("runs[0].properties must be a JSON object")
    else:
        quals = props.get("tacsQualifications")
        if not isinstance(quals, list):
            problems.append("runs[0].properties.tacsQualifications must be a JSON array")
        else:
            for sentence in QUALIFICATIONS:
                if sentence not in quals:
                    problems.append("run-level qualification is missing")
                    break
        status = props.get("tacsAnalysisStatus")
        if status != "not_requested":
            problems.append("runs[0].properties.tacsAnalysisStatus is not deterministic not_requested")
    driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
    description = driver.get("fullDescription") if isinstance(driver, dict) else None
    text = description.get("text") if isinstance(description, dict) else None
    if not isinstance(text, str):
        problems.append("tool.driver.fullDescription.text is missing")
    else:
        for sentence in QUALIFICATIONS:
            if sentence not in text:
                problems.append("driver description is missing a required qualification")
                break
    return problems


def sarif_document_problems(
    report: dict[str, Any],
    sarif: Any,
    *,
    checkout_root: Path,
    path_prefix: str = DEFAULT_SARIF_PATH_PREFIX,
) -> list[str]:
    """General consumer checks: SARIF must represent the supplied canonical report.

    Fixture-specific representative locations are not required. A genuine
    zero-candidate report with an empty results array is valid.
    """
    problems: list[str] = []
    if not isinstance(sarif, dict):
        return ["SARIF document must be a JSON object"]
    if sarif.get("version") != SARIF_VERSION:
        problems.append("SARIF version is not 2.1.0")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) != 1:
        problems.append("SARIF must contain exactly one run")
        return problems
    run = runs[0]
    if not isinstance(run, dict):
        problems.append("SARIF runs[0] must be a JSON object")
        return problems
    tool = _require_object(run.get("tool"), "runs[0].tool", problems)
    if tool is not None:
        driver = _require_object(tool.get("driver"), "runs[0].tool.driver", problems)
        if driver is not None and driver.get("name") != "TACS":
            problems.append("tool.driver.name is not TACS")
    problems.extend(_run_qualification_problems(run))
    results = run.get("results")
    if not isinstance(results, list):
        problems.append("runs[0].results must be a JSON array")
        return problems

    candidates = report.get("candidates")
    if not isinstance(candidates, list):
        problems.append("report candidates must be a JSON array")
        return problems
    if len(results) != len(candidates):
        problems.append("SARIF result count does not match the canonical candidate count")

    by_id: dict[str, dict[str, Any]] = {}
    duplicate_candidate_ids = False
    for index, candidate in enumerate(candidates):
        if not isinstance(candidate, dict):
            problems.append(f"candidates[{index}] must be a JSON object")
            continue
        cid = candidate.get("candidate_id")
        if not isinstance(cid, str) or not cid:
            problems.append(f"candidates[{index}].candidate_id is missing")
            continue
        if cid in by_id:
            duplicate_candidate_ids = True
        by_id[cid] = candidate
    if duplicate_candidate_ids:
        problems.append("canonical report contains duplicate candidate ids")

    seen_ids: list[str] = []
    for index, result in enumerate(results):
        where = f"results[{index}]"
        if not isinstance(result, dict):
            problems.append(f"{where} must be a JSON object")
            continue
        if result.get("level") != "note":
            problems.append(f"{where} severity is not note")
        message = result.get("message")
        text = message.get("text") if isinstance(message, dict) else None
        if not isinstance(text, str):
            problems.append(f"{where} message text is missing")
        else:
            if QUALIFICATIONS[0] not in text:
                problems.append(f"{where} message lacks the required review qualification")
            if "LLM analysis was not requested" not in text:
                problems.append(f"{where} message lacks deterministic not-requested status")
        props = result.get("properties")
        if not isinstance(props, dict):
            problems.append(f"{where} properties must be a JSON object")
            continue
        cid = props.get("tacsCandidateId")
        if not isinstance(cid, str) or not cid:
            problems.append(f"{where} is missing a candidate id")
            continue
        seen_ids.append(cid)
        if props.get("tacsAssessmentAvailability") != "not_requested":
            problems.append(f"{where} assessment availability is not deterministic not_requested")
        if props.get("tacsAssessments") not in ([],):
            if not isinstance(props.get("tacsAssessments"), list) or props.get("tacsAssessments"):
                problems.append(f"{where} asserts model assessments on a deterministic report")
        candidate = by_id.get(cid)
        if candidate is None:
            problems.append(f"{where} candidate id is not in the canonical report")
            continue
        expected_rule = expected_sarif_rule_id(candidate)
        if expected_rule is None:
            problems.append(f"{where} has no independently derivable rule identity")
        elif result.get("ruleId") != expected_rule:
            problems.append(f"{where} rule identity does not match the canonical candidate")
        try:
            expected_uri = expected_artifact_uri(str(candidate.get("file") or ""), path_prefix)
        except CheckError as exc:
            problems.append(str(exc))
            continue
        locations = result.get("locations")
        if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
            problems.append(f"{where} location is missing")
            continue
        physical = locations[0].get("physicalLocation")
        if not isinstance(physical, dict):
            problems.append(f"{where} physical location is missing")
            continue
        artifact = physical.get("artifactLocation")
        region = physical.get("region")
        uri = artifact.get("uri") if isinstance(artifact, dict) else None
        if not isinstance(uri, str):
            problems.append(f"{where} artifact URI is missing")
            continue
        try:
            decoded = _decode_artifact_uri(uri)
        except CheckError as exc:
            problems.append(str(exc))
            continue
        if decoded != expected_uri:
            problems.append(f"{where} source path does not match the canonical candidate")
        start_line = region.get("startLine") if isinstance(region, dict) else None
        if type(start_line) is not int or start_line < 1:
            problems.append(f"{where} start line is not a positive integer")
            continue
        candidate_line = candidate.get("line")
        if type(candidate_line) is not int or start_line != candidate_line:
            problems.append(f"{where} start line does not match the canonical candidate")
        try:
            source_path = resolve_checkout_file(checkout_root, uri)
            with source_path.open("r", encoding="utf-8", errors="replace") as handle:
                line_count = sum(1 for _ in handle)
            if start_line > line_count:
                problems.append(f"{where} start line is past the end of the source file")
        except CheckError as exc:
            problems.append(str(exc))
        fingerprints = result.get("partialFingerprints")
        if not isinstance(fingerprints, dict) or FINGERPRINT_PROPERTY not in fingerprints:
            problems.append(f"{where} is missing the TACS fingerprint")

    if len(seen_ids) != len(set(seen_ids)):
        problems.append("SARIF results contain duplicate candidate ids")
    if sorted(seen_ids) != sorted(by_id):
        problems.append("SARIF candidate identity coverage does not match the canonical report")
    dumped = json.dumps(sarif)
    for marker in ("one_line_snippet", "source_snippet", "full_function"):
        if marker in dumped:
            problems.append("SARIF document contains a prohibited source-context marker")
            break
    return problems


DEMO_BASELINE_REPRESENTATIVES = (
    ("session.c", 14, "TACS-DISC-arithmetic_scanner"),
    ("session.c", 21, "TACS-DISC-time_t_cast"),
)


def baseline_profile_problems(
    report: dict[str, Any],
    sarif: dict[str, Any],
    *,
    profile: str,
    path_prefix: str = DEFAULT_SARIF_PATH_PREFIX,
) -> list[str]:
    """Fixture-specific expectations. Not part of general evidence validation."""
    if profile != "demo":
        return ["unknown baseline profile"]
    problems: list[str] = []
    results = ((sarif.get("runs") or [{}])[0].get("results")) if isinstance(sarif, dict) else None
    if not isinstance(results, list):
        return ["baseline profile requires a SARIF results array"]
    present = set()
    for result in results:
        if not isinstance(result, dict):
            continue
        locations = result.get("locations") or []
        if not locations or not isinstance(locations[0], dict):
            continue
        physical = locations[0].get("physicalLocation") or {}
        uri = (physical.get("artifactLocation") or {}).get("uri")
        line = (physical.get("region") or {}).get("startLine")
        present.add((uri, line, result.get("ruleId")))
    for filename, line, rule_id in DEMO_BASELINE_REPRESENTATIVES:
        expected = (expected_artifact_uri(filename, path_prefix), line, rule_id)
        if expected not in present:
            problems.append("baseline profile is missing a representative result")
    return problems


def build_sarif_provenance(
    *,
    base: dict[str, Any],
    sarif_sha256: str,
    path_prefix: str,
    result_count: int,
    analysis_category: str,
) -> dict[str, Any]:
    provenance = json.loads(json.dumps(base))
    evidence = provenance.setdefault("evidence", {})
    evidence["sarif"] = {
        "file": "findings.sarif",
        "sha256": sarif_sha256,
        "path_prefix": path_prefix,
        "result_count": result_count,
    }
    provenance["sarif"] = {
        "analysis_category": analysis_category,
        "format": f"sarif-{SARIF_VERSION}",
        "renderer": "tacs render --format sarif",
    }
    return provenance


def verify_sarif_artifact(artifact_dir: Path) -> dict[str, Any]:
    entries = sorted(artifact_dir.iterdir()) if artifact_dir.is_dir() else []
    present = [p.name for p in entries]
    if present != sorted(SARIF_ARTIFACT_FILES):
        raise CheckError(
            f"SARIF artifact directory holds {present}, expected exactly {sorted(SARIF_ARTIFACT_FILES)}"
        )
    irregular = [p.name for p in entries if p.is_symlink() or not p.is_file()]
    if irregular:
        raise CheckError(f"artifact entries must be regular files: {', '.join(irregular)}")
    provenance = load_json_object(artifact_dir / "provenance.json", "provenance")
    evidence = provenance.get("evidence")
    if not isinstance(evidence, dict):
        raise CheckError("provenance.json has no evidence section")
    problems = []
    for key, expected_file in SARIF_EVIDENCE_FILES.items():
        entry = evidence.get(key)
        if not isinstance(entry, dict) or entry.get("file") != expected_file:
            problems.append(f"provenance evidence.{key}.file must be {expected_file}")
        elif sha256_file(artifact_dir / expected_file) != entry.get("sha256"):
            problems.append(f"{expected_file} does not match its provenance digest")
    sarif_meta = provenance.get("sarif")
    if not isinstance(sarif_meta, dict):
        problems.append("provenance.sarif must be a JSON object")
    else:
        category = sarif_meta.get("analysis_category")
        if not isinstance(category, str) or not category.startswith("/tacs/"):
            problems.append("provenance.sarif.analysis_category is missing or invalid")
    fail_with(problems, "SARIF artifact verification failed")
    return provenance


def render_sarif_summary(
    report: dict[str, Any],
    provenance: dict[str, Any],
    artifact_name: str,
    *,
    sarif_sha256: str,
    result_count: int,
    upload_status: str = "pending upload",
) -> str:
    base = render_summary(report, provenance, artifact_name)
    category = provenance.get("sarif", {}).get("analysis_category", DEFAULT_SARIF_CATEGORY)
    extra = [
        "",
        "## SARIF code-scanning pilot",
        "",
        "| Item | Value |",
        "| --- | --- |",
        f"| SARIF results | {md_cell(result_count)} |",
        f"| Analysis category | {md_cell(category)} |",
        f"| Pre-upload SARIF SHA-256 | {md_cell(sarif_sha256)} |",
        f"| Upload / processing | {md_cell(upload_status)} |",
        "",
        "GitHub code-scanning alerts are a downstream interpretation of this SARIF evidence.",
        "Alert severity must not be read as confirmed vulnerability severity.",
        "The retained `findings.sarif` is the pre-upload document; the upload action may enrich "
        "fingerprints before submission.",
        "",
    ]
    return base.rstrip() + "\n" + "\n".join(extra)


def cmd_finalize_sarif(args: argparse.Namespace) -> None:
    fail_with(
        invocation_problems(
            repository=args.repository,
            checkout_sha=args.checkout_sha,
            pr_head_sha=args.pr_head_sha,
            event_name=args.event_name,
            min_risk=args.min_risk,
        ),
        "invalid workflow inputs",
    )
    if not is_full_sha(args.expected_tacs_revision):
        raise CheckError("expected TACS revision must be a full 40-character lowercase SHA")
    env_source_path = portable_path(args.env_config)
    path_prefix = args.sarif_path_prefix
    if path_prefix != DEFAULT_SARIF_PATH_PREFIX:
        # Allow only the approved demo prefix in this helper.
        raise CheckError(
            f"sarif path prefix {path_prefix!r} is not the approved demo prefix "
            f"{DEFAULT_SARIF_PATH_PREFIX!r}"
        )
    category = args.analysis_category
    if category != DEFAULT_SARIF_CATEGORY:
        raise CheckError(
            f"analysis category {category!r} is not the approved category "
            f"{DEFAULT_SARIF_CATEGORY!r}"
        )

    tacs = verify_install(args.expected_tacs_revision)
    config = validate_env_file(args.env_config)
    report = load_json_object(args.report, "report")
    fail_with(
        report_problems(report, config, scan_root=args.scan_root),
        "report failed consistency checks",
    )
    sarif = load_json_object(args.sarif, "SARIF document")
    fail_with(
        sarif_document_problems(
            report,
            sarif,
            checkout_root=args.checkout_root,
            path_prefix=path_prefix,
        ),
        "SARIF document failed consumer checks",
    )
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    if any(args.artifact_dir.iterdir()):
        raise CheckError(f"artifact directory {args.artifact_dir} is not empty")
    report_sha256 = copy_exact(args.report, args.artifact_dir / "findings.json")
    env_sha256 = copy_exact(args.env_config, args.artifact_dir / "env_config.json")
    sarif_sha256 = copy_exact(args.sarif, args.artifact_dir / "findings.sarif")
    base = build_provenance(
        tacs=tacs,
        report=report,
        report_sha256=report_sha256,
        env_source_path=env_source_path,
        env_sha256=env_sha256,
        rules_sha256=sha256_file(packaged_rules_path()),
        repository=args.repository,
        checkout_sha=args.checkout_sha,
        pr_head_sha=args.pr_head_sha,
        event_name=args.event_name,
        min_risk=args.min_risk,
    )
    provenance = build_sarif_provenance(
        base=base,
        sarif_sha256=sarif_sha256,
        path_prefix=path_prefix,
        result_count=len(sarif["runs"][0]["results"]),
        analysis_category=category,
    )
    (args.artifact_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    verify_sarif_artifact(args.artifact_dir)
    args.summary_out.write_text(
        render_sarif_summary(
            report,
            provenance,
            args.artifact_name,
            sarif_sha256=sarif_sha256,
            result_count=len(report["candidates"]),
        ),
        encoding="utf-8",
    )
    print(f"SARIF report valid; artifact assembled in {args.artifact_dir}")
    print(f"pre-upload SARIF sha256={sarif_sha256}")


def cmd_validate_sarif(args: argparse.Namespace) -> None:
    report = load_json_object(args.report, "report")
    sarif = load_json_object(args.sarif, "SARIF document")
    fail_with(
        sarif_document_problems(
            report,
            sarif,
            checkout_root=args.checkout_root,
            path_prefix=args.sarif_path_prefix,
        ),
        "SARIF document failed consumer checks",
    )
    if args.baseline_profile:
        fail_with(
            baseline_profile_problems(
                report,
                sarif,
                profile=args.baseline_profile,
                path_prefix=args.sarif_path_prefix,
            ),
            "baseline profile failed",
        )
    print(
        f"SARIF valid: {len(sarif['runs'][0]['results'])} results; "
        f"prefix={args.sarif_path_prefix!r}"
    )


def cmd_verify_sarif_artifact(args: argparse.Namespace) -> None:
    provenance = verify_sarif_artifact(args.artifact_dir)
    if args.expected_checkout_sha:
        actual = provenance.get("consumer", {}).get("checkout_revision")
        if actual != args.expected_checkout_sha:
            raise CheckError(
                f"artifact checkout revision is {actual!r}, expected {args.expected_checkout_sha!r}"
            )
    if args.expected_tacs_revision:
        actual = provenance.get("tacs", {}).get("installed_revision")
        if actual != args.expected_tacs_revision:
            raise CheckError(
                f"artifact TACS revision is {actual!r}, expected {args.expected_tacs_revision!r}"
            )
    if args.expected_sarif_sha256:
        actual = provenance.get("evidence", {}).get("sarif", {}).get("sha256")
        if actual != args.expected_sarif_sha256:
            raise CheckError("artifact SARIF digest does not match the expected value")
    if args.expected_category:
        actual = provenance.get("sarif", {}).get("analysis_category")
        if actual != args.expected_category:
            raise CheckError(
                f"artifact analysis category is {actual!r}, expected {args.expected_category!r}"
            )
    print(f"SARIF artifact verified: {', '.join(SARIF_ARTIFACT_FILES)}")


# --- Commands ---------------------------------------------------------------------------


def cmd_verify_install(args: argparse.Namespace) -> None:
    identity = verify_install(args.expected_revision)
    print(
        f"{identity['distribution']} {identity['version']} installed from {identity['source_url']}"
    )
    print(f"installed revision {identity['installed_revision']} matches the pinned revision")


def cmd_rules_path(args: argparse.Namespace) -> None:
    print(packaged_rules_path())


def cmd_validate_env(args: argparse.Namespace) -> None:
    validate_env_file(args.config)
    print(f"environment config valid: {args.config}")


def cmd_finalize(args: argparse.Namespace) -> None:
    fail_with(
        invocation_problems(
            repository=args.repository,
            checkout_sha=args.checkout_sha,
            pr_head_sha=args.pr_head_sha,
            event_name=args.event_name,
            min_risk=args.min_risk,
        ),
        "invalid workflow inputs",
    )
    env_source_path = portable_path(args.env_config)
    tacs = verify_install(args.expected_tacs_revision)
    config = validate_env_file(args.env_config)
    report = load_json_object(args.report, "report")
    fail_with(
        report_problems(report, config, scan_root=args.scan_root),
        "report failed consistency checks",
    )

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    if any(args.artifact_dir.iterdir()):
        raise CheckError(f"artifact directory {args.artifact_dir} is not empty")
    report_sha256 = copy_exact(args.report, args.artifact_dir / "findings.json")
    env_sha256 = copy_exact(args.env_config, args.artifact_dir / "env_config.json")
    provenance = build_provenance(
        tacs=tacs,
        report=report,
        report_sha256=report_sha256,
        env_source_path=env_source_path,
        env_sha256=env_sha256,
        rules_sha256=sha256_file(packaged_rules_path()),
        repository=args.repository,
        checkout_sha=args.checkout_sha,
        pr_head_sha=args.pr_head_sha,
        event_name=args.event_name,
        min_risk=args.min_risk,
    )
    (args.artifact_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    verify_artifact(args.artifact_dir)
    args.summary_out.write_text(
        render_summary(report, provenance, args.artifact_name), encoding="utf-8"
    )
    print(f"report valid; artifact assembled in {args.artifact_dir}")


def cmd_verify_artifact(args: argparse.Namespace) -> None:
    verify_artifact(args.artifact_dir)
    print(f"artifact verified: {', '.join(ARTIFACT_FILES)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify-install")
    verify.add_argument("--expected-revision", required=True)
    verify.set_defaults(handler=cmd_verify_install)

    sub.add_parser("rules-path").set_defaults(handler=cmd_rules_path)

    env = sub.add_parser("validate-env")
    env.add_argument("config", type=Path)
    env.set_defaults(handler=cmd_validate_env)

    fin = sub.add_parser("finalize")
    for name in ("report", "env-config", "artifact-dir", "summary-out"):
        fin.add_argument(f"--{name}", type=Path, required=True)
    for name in ("scan-root", "expected-tacs-revision", "repository", "checkout-sha"):
        fin.add_argument(f"--{name}", required=True)
    fin.add_argument("--pr-head-sha", required=True, help="empty unless event is pull_request")
    fin.add_argument("--event-name", required=True, choices=EVENTS)
    fin.add_argument("--min-risk", required=True, choices=MIN_RISKS)
    fin.add_argument("--artifact-name", required=True)
    fin.set_defaults(handler=cmd_finalize)

    art = sub.add_parser("verify-artifact")
    art.add_argument("--artifact-dir", type=Path, required=True)
    art.set_defaults(handler=cmd_verify_artifact)

    fin_s = sub.add_parser("finalize-sarif")
    for name in ("report", "env-config", "sarif", "artifact-dir", "summary-out", "checkout-root"):
        fin_s.add_argument(f"--{name}", type=Path, required=True)
    for name in ("scan-root", "expected-tacs-revision", "repository", "checkout-sha"):
        fin_s.add_argument(f"--{name}", required=True)
    fin_s.add_argument("--pr-head-sha", required=True, help="empty unless event is pull_request")
    fin_s.add_argument("--event-name", required=True, choices=EVENTS)
    fin_s.add_argument("--min-risk", required=True, choices=MIN_RISKS)
    fin_s.add_argument("--artifact-name", required=True)
    fin_s.add_argument("--sarif-path-prefix", default=DEFAULT_SARIF_PATH_PREFIX)
    fin_s.add_argument("--analysis-category", default=DEFAULT_SARIF_CATEGORY)
    fin_s.set_defaults(handler=cmd_finalize_sarif)

    val = sub.add_parser("validate-sarif")
    val.add_argument("--report", type=Path, required=True)
    val.add_argument("--sarif", type=Path, required=True)
    val.add_argument("--checkout-root", type=Path, required=True)
    val.add_argument("--sarif-path-prefix", default=DEFAULT_SARIF_PATH_PREFIX)
    val.add_argument("--baseline-profile", default="")
    val.set_defaults(handler=cmd_validate_sarif)

    vs = sub.add_parser("verify-sarif-artifact")
    vs.add_argument("--artifact-dir", type=Path, required=True)
    vs.add_argument("--expected-checkout-sha")
    vs.add_argument("--expected-tacs-revision")
    vs.add_argument("--expected-sarif-sha256")
    vs.add_argument("--expected-category")
    vs.set_defaults(handler=cmd_verify_sarif_artifact)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.handler(args)
    except CheckError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
