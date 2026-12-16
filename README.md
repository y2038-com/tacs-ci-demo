# tacs-ci-demo

A small C project that runs the
[Time Assurance Code Scanner (TACS)](https://github.com/y2038-com/time_assurance_code_scanner)
in its own GitHub Actions workflow. It shows how an independent repository can install
TACS, declare its own target environment, and publish deterministic scan evidence as a
workflow artifact.

This repository is a consumer of TACS, not part of it. It uses only the public `tacs scan`
command, the rule catalog and environment schema shipped in the TACS package, and a small
helper script of its own.

Current scope: deterministic, artifact-based CI integration, plus an optional SARIF
code-scanning pilot workflow. A supported reusable TACS GitHub Action is still future
work under
[TACS issue #31](https://github.com/y2038-com/time_assurance_code_scanner/issues/31).

## What the workflow does

[`.github/workflows/tacs-scan.yml`](.github/workflows/tacs-scan.yml) runs on pull
requests, pushes to `main` and manual dispatch:

1. Installs TACS into a temporary virtual environment from a pinned commit
   (`TACS_REVISION`) with a normal, non-editable `pip install`.
2. Verifies that the installed package came from the official TACS repository at that
   commit, using the PEP 610 `direct_url.json` that pip records.
3. Runs the helper's unit tests, then checks that the checkout is the expected revision.
4. Validates `.tacs/target.env_config.json` against the environment schema shipped with
   TACS.
5. Scans `src/` with `--llm none --min-risk medium` from a temporary working directory,
   so TACS session files never land in the checkout or the artifact.
6. Checks the canonical report for internal consistency and deterministic semantics,
   then assembles and verifies a three-file artifact (kept for 14 days):

   | File | Contents |
   | --- | --- |
   | `findings.json` | Canonical TACS report, byte-for-byte as TACS wrote it (authoritative) |
   | `env_config.json` | Exact copy of the target configuration that was scanned against |
   | `provenance.json` | TACS version and commit, this repository's revisions and event, scan settings, SHA-256 digests |

7. Writes a job summary of counts taken from the canonical report.

The workflow needs no secrets, no LLM provider account and only `contents: read`. Review
candidates never fail it. Installation, configuration, scan, validation or upload failures
do, and the job summary then says the run was unsuccessful.

To inspect a run, open it under the repository's **Actions** tab: the summary appears on
the run page and the artifact under **Artifacts**.


### SARIF code-scanning pilot

[`.github/workflows/tacs-sarif.yml`](.github/workflows/tacs-sarif.yml) is a separate pilot
that installs a newer TACS revision with SARIF export, renders `findings.sarif`, and
uploads it to GitHub code scanning. It does **not** replace the artifact-only workflow.

| Item | Value |
| --- | --- |
| Workflow | `tacs-sarif.yml` (scan job + upload job) |
| TACS revision | `a617ac7bbc8d047f18c2c64c02c9ff744bf75300` (package version still `0.2.0`) |
| Triggers | push to `main`; same-repository pull requests targeting `main`; `workflow_dispatch` |
| Analysis category | `/tacs/deterministic/ilp32_signed_32bit` |
| Artifact | `tacs-sarif-results` (`findings.json`, `env_config.json`, `provenance.json`, `findings.sarif`) |
| Upload action | `github/codeql-action/upload-sarif` @ `536ab0cf…` (v4.39.7) |

The scan job uses `contents: read` only. The upload job adds `security-events: write`,
re-checks out the scanned revision, runs the demonstration consumer helper to verify
artifact digests, and uploads the **pre-upload** SARIF. Splitting the jobs keeps
elevated `security-events` permission out of scanner installation and execution. It
does not create a boundary against workflow or helper code controlled by this
repository. The official upload action may enrich fingerprints before submission;
retained artifact bytes are the pre-upload document.

SARIF source URIs must stay inside the `src` scan-root mapping. Paths that use
absolute locations, traversal, malformed encodings, or symlink components are
rejected.

Rendering uses the public CLI, not a private renderer API:

```bash
tacs render findings.json --format sarif --sarif-path-prefix src --out findings.sarif
```

The canonical report remains the authority for candidate identity, source line, rule
identity, and risk. SARIF is a consumer view: one result per candidate, repository-relative
paths under `src`, and uniform `note` severity. Catalog hits keep their `TACS-RULE-*`
identity. Discovered candidates without a catalog rule use `TACS-DISC-<discovery_method>`.
The workflow does not treat SARIF `level` as a confirmed vulnerability severity.

The four-file artifact keeps the SARIF document from before upload. The upload action may
add `primaryLocationLineHash` when it submits the file. Retained artifact bytes are not
claimed to equal the submitted payload.

Fork pull requests and Dependabot pull requests do not run this workflow. A failed
configuration check, scan, or render fails the scan job and skips upload, so a failed
run cannot publish an empty result set in place of the failed analysis. Findings are
not a required pull-request check.

For `pull_request` events GitHub checks out a synthetic merge commit. Provenance records
that scanned revision separately from the pull request head revision. Those two SHAs are
not interchangeable.

Findings are candidates for human review, not confirmed defects.
A clean scan does not establish that the code is free of time rollover risks.

### Observed code-scanning behavior

These observations are from the feature branch and from a same-repository pull request.
They are not verified default-branch behavior. No default-branch analysis has been
uploaded. Alert numbers are not guaranteed to stay stable across arbitrary edits.

- Repeating an identical upload created another analysis and did not duplicate the
  existing feature-branch alerts.
- Moving source lines kept an alert number when GitHub still matched the result, and
  updated that alert's line. Inserting text that changes the upload action's rolling
  line hash can mark the previous alert fixed on the branch and open a new alert number
  even when the reported line text is unchanged. That hash is added by the upload
  action; the pre-upload SARIF fingerprint is `tacs/v1` only.
- Removing a candidate marked the corresponding feature-branch alert fixed. Restoring
  the same source reopened the same alert number. That fixed state was the state on
  `refs/heads/feature-sarif-code-scanning-pilot`. It was not a default-branch closure.
- A successful scan with zero candidates uploaded an empty `results` array and one run.
  GitHub then reported the earlier feature-branch alerts fixed. The default branch still
  had no analysis.
- An invalid target configuration failed before the scan. No SARIF artifact was
  published, the upload job was skipped, and no new analysis was created. Existing
  alerts stayed as they were.
- Pull request annotations are not expected for alerts whose locations are outside the
  pull request diff. A workflow-only change can still produce branch or pull-request
  code-scanning results without inline annotations.


### Pinned scanner snapshots

Each workflow pins its own full TACS commit. Package version may still report `0.2.0`,
so provenance records both the version and the exact commit.

| Workflow | `TACS_REVISION` |
| --- | --- |
| `tacs-scan.yml` (Phase 1B artifact) | `9ca6e740eba5a07e1a9ca69678c919790584819a` |
| `tacs-sarif.yml` (SARIF pilot) | `a617ac7bbc8d047f18c2c64c02c9ff744bf75300` |

## Target configuration

`.tacs/target.env_config.json` declares a synthetic 32-bit legacy target: ILP32, signed
32-bit `time_t`, time64 entry points and `_TIME_BITS` support unknown, C library
unspecified. `mitigation_path: upgrade_env` is required by the schema for this scenario
and is illustrative, not a recommendation. The configuration is an analysis assumption,
not a characterization of a real product. Building the code on a 64-bit (LP64)
development machine or GitHub runner does not verify the ILP32 ABI.

## Examples and observed evidence

| Function | What it illustrates |
| --- | --- |
| `event_record_init` (`src/event_log.c`) | Absolute timestamp stored in a signed 32-bit persisted field via `(int32_t)now`. Such a field cannot represent times after 2038-01-19T03:14:07Z; C does not define a portable result for the out-of-range conversion |
| `event_log_write_raw_time` (`src/event_log.c`) | Raw write of four bytes of a `time_t`. The bytes depend on `time_t` width, representation and byte order; this is not portable serialization |
| `session_expiry` (`src/session.c`) | Expiry time narrowed to `int` via `(int)(now + ttl_seconds)` |
| `session_is_expired` (`src/session.c`) | Narrowed current time `(int)time(NULL)` compared with a narrowed expiry |
| `session_expiry_wide` (`src/session.c`) | Expiry kept in `time_t`. This avoids the extra explicit narrowing but is not Y2038-ready on the declared target, whose `time_t` is itself 32 bits |
| `uptime_ms` (`src/uptime.c`) | Unsigned 32-bit monotonic millisecond counter. It wraps after about 49.7 days, a duration-handling concern rather than a calendar-time rollover |

Observed with the pinned TACS revision (7 files, 164 lines): 14 deterministic candidates
(13 from high-risk rules, 1 medium), 6 functions containing candidates, 6 retained
compatibility findings, 0 model assessments. How each example was reached:

| Function | Direct candidate evidence |
| --- | --- |
| `session_is_expired` | The narrowing cast itself (`cast_from_time`), plus the `time()` call |
| `session_expiry` | The `+` on the time value (`arithmetic_+`, the medium candidate), plus `time()` and `time_t`. The `(int)` cast is not a separate candidate |
| `event_record_init` | Only the `time()` call and `time_t` declaration. The `int32_t` field and the `(int32_t)` cast are not candidates |
| `event_log_write_raw_time` | Only `time()` and `time_t`. The four-byte write is not identified as an I/O-width issue |
| `session_expiry_wide` | `time_t` in the signature and the `time()` call |
| `uptime_ms` | `struct timespec` and `clock_gettime` |

The 14th candidate is the `time_t` prototype in `src/session.h`, outside any function.
`event_log_append` contains no candidate. Each function with candidates is retained as one
compatibility finding with no verdict (`y2038_issue: abstain`, confidence 0), because no
model analysis runs. In this mode TACS produces an inventory of time-handling code for
human review: the safer and monotonic examples appear alongside the risky ones.

Findings are candidates for human review, not confirmed defects.
A clean scan does not establish that the code is free of time rollover risks.
This demonstration makes no claim about TACS precision, recall or completeness, and a
successful run is not evidence of Y2038 readiness.

## Reproducing locally

Requires Python 3.12+, Git and network access to GitHub and PyPI. Commands run from the
repository root.

### Quick scan

```sh
python3 -m venv .venv
.venv/bin/python -m pip install \
  "time-assurance-code-scanner @ git+https://github.com/y2038-com/time_assurance_code_scanner.git@9ca6e740eba5a07e1a9ca69678c919790584819a"
RULES="$(.venv/bin/python .github/scripts/tacs_report.py rules-path)"
.venv/bin/tacs scan --root src --rules "$RULES" --env-config .tacs/target.env_config.json \
  --llm none --min-risk medium --out findings.json
```

TACS also writes intermediate session files under `results/scans/` in the current
directory (ignored by Git).

### CI-equivalent run

```sh
scripts/local_ci_scan.sh
```

The script reads `TACS_REVISION` from the workflow, verifies the installed scanner,
validates the configuration, scans from a temporary directory, checks the report and
assembles the three artifact files, then prints the job summary and the artifact
location. Its provenance uses an illustrative event (`workflow_dispatch`, repository
`local/tacs-ci-demo`); only provenance from a GitHub-hosted run reflects GitHub's event
data.

The script scans committed content only: it stops before installing or scanning if
`git status` reports any modified, staged or untracked file that is not ignored by
`.gitignore`, because provenance names the `HEAD` commit. Ignored items such as `.venv/`,
`results/`, `findings.json` and build outputs are allowed. Use the quick scan above to scan
working-tree modifications.

Optional environment variables (relative paths are resolved from the repository root):

- `TACS_VENV`: reuse an existing environment, for example `TACS_VENV=.venv` from the quick
  scan. Its installation is still verified against `TACS_REVISION`.
- `TACS_WORK_DIR`: where to put the work files instead of a new `mktemp -d` directory.
  It may exist but must not hold results from an earlier run. It receives the virtual
  environment (unless `TACS_VENV` is set), the TACS session files (`scan/`), the raw
  report (`output/`), the three-file artifact (`artifact/`) and `summary.md`.

The script never deletes the work directory, so local artifacts remain until you remove
them. A directory inside the repository should be one that `.gitignore` covers, such as
`results/`, or the next run will see an untracked change.

Helper tests: `.venv/bin/python -m unittest discover -s tests`.

Building the examples is optional and not part of the scan: `make && ./demo`.

### Scan scope

By default `tacs scan` scans C/C++ sources and headers and excludes `**/tests/**`.
Supplying any `--exclude` replaces that default list rather than adding to it.

## Adapting this example

The minimum integration is a single command after installing TACS:
`tacs scan --root <dir> --rules <catalog> --env-config <config> --llm none --out findings.json`.
Everything else here (installation checks, report validation, provenance and the
three-file artifact) is evidence infrastructure for this demonstration.

`.github/scripts/tacs_report.py` is specific to this demonstration. It is not a TACS
API, and TACS does not support or version it. If you copy it, note that:

- It expects report schema `1.3` and the configuration ID `ilp32_signed_32bit`
  (`EXPECTED_SCHEMA_VERSION` and `EXPECTED_CONFIG_ID`). A different configuration file
  will usually need the expected ID updated, and a new TACS revision may change the
  schema version.
- The source root (`src`), configuration location (`.tacs/target.env_config.json`) and
  minimum risk (`medium`) are set in the workflow's `env` block and repeated in
  `scripts/local_ci_scan.sh`. Changing them may require editing both.
- It is deliberately not a configuration framework; adapt the code directly.

A reusable TACS GitHub Action is planned in
[TACS issue #31](https://github.com/y2038-com/time_assurance_code_scanner/issues/31).

## Security and trust

- Both workflows use `pull_request`, never `pull_request_target`. The SARIF upload job
  requests `security-events: write` only for pushes to `main`, manual dispatch, and
  same-repository pull requests that are not from Dependabot. Fork pull requests are
  not scanned or uploaded. The scan job does not receive `security-events: write`.
  The upload job still executes this repository's consumer helper, so the job split is
  not a boundary against workflow or helper code in a trusted same-repository change.
- The workflow, scanner pin, helper and target configuration all come from the revision
  being tested, so a pull request can change what is scanned and how it is reported.
  Treat results as informational; the scan is not a required check.
- Actions are pinned by commit SHA and TACS by full commit, checked after installation
  against the metadata pip records. That check confirms which source pip was asked to
  install; it is not independent supply-chain attestation. TACS's own Python dependencies
  are resolved at install time and are not pinned.
- No LLM credentials are configured. Deterministic scanning makes no LLM provider
  requests. Installing TACS and uploading SARIF still use the network. This workflow
  does not sandbox the scanner off the network. Whether TACS looks up provider
  credentials when LLM analysis is disabled remains
  [TACS issue #67](https://github.com/y2038-com/time_assurance_code_scanner/issues/67).
- `findings.json` contains source context (code snippets). Artifacts of this public
  repository are public by design. Private repositories using the same approach should
  restrict who can read workflow artifacts.
- `provenance.json` records what this workflow run says it did. It is not an independent
  attestation of the scanner, the scanned code or the report, and a successful run is
  not proof of complete discovery or the absence of time rollover vulnerabilities.

## License

Copyright (c) 2026 Y2038.com LLC. Licensed under the Apache License, Version 2.0; see
[LICENSE](LICENSE).
