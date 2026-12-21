# CRA-SME Toolkit

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23502171.svg)](https://doi.org/10.5281/zenodo.23502171)
[![ci](https://github.com/oltoHalmstad/cra-sme-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/oltoHalmstad/cra-sme-toolkit/actions/workflows/ci.yml)
![licence: Apache-2.0 (code) / CC BY 4.0 (docs, data)](https://img.shields.io/badge/licence-Apache--2.0%20%7C%20CC%20BY%204.0-blue)

**A risk-driven, evidence-based research toolkit for implementing the EU Cyber Resilience Act (Regulation (EU) 2024/2847) in SMEs.** Version 1.3.1, research edition, 21 December 2026.

> **Not legal advice. Not an official CRA assessment. Not a certification.** The risk scores are research instruments and are not EU thresholds. Nothing here establishes CRA applicability or conformity.

## Install and run
```bash
git clone https://github.com/oltoHalmstad/cra-sme-toolkit && cd cra-sme-toolkit
# (or download the earlier v1.3.0 archive from https://doi.org/10.5281/zenodo.23502171)
python -m pip install -e ".[test,notebooks]"     # Python ≥ 3.12
pytest                                            # needs the [test] extra
python tools/run_notebooks.py                     # re-execute the eight notebooks
```

## How to cite
For [v1.3.1](https://github.com/oltoHalmstad/cra-sme-toolkit/tree/v1.3.1), cite the GitHub version until a version-specific DOI is available. The DOI badge and citation below refer to v1.3.0. GitHub's "Cite this repository" button reads `CITATION.cff`.

> Torstensson, O., & Prokopovych-Tkachenko, D. (2026). *CRA-SME Toolkit: a risk-driven, evidence-based research toolkit for EU Cyber Resilience Act implementation in SMEs* (Version 1.3.0) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.23502171

## Authors and contributors
- **Olga Torstensson** ([ORCID 0009-0007-2169-6851](https://orcid.org/0009-0007-2169-6851); School of Information Technology, Halmstad University): concept, research design, maintainer.
- **Dmytro Prokopovych-Tkachenko** ([ORCID 0000-0002-6590-3898](https://orcid.org/0000-0002-6590-3898); Department of Cybersecurity and Information Technologies, University of Customs and Finance, Dnipro, Ukraine): co-author.
- Software, analysis scripts and documentation were developed with the assistance of an AI system (Claude, Anthropic); commits made that way carry a `Co-Authored-By: Claude` trailer. The maintainer reviews all changes and is responsible for the content.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Cite the software through `CITATION.cff` (see *How to cite* above).

## Licensing
| Part | Licence |
|---|---|
| Code: `crasme/`, `tools/`, `tests/`, `automation/`, `schemas/`, shell scripts, notebook code cells | [Apache-2.0](LICENSES/Apache-2.0.txt) |
| Documentation, templates, `comparison/`, experiment protocols and data templates, `data/` catalogue, workbooks, notebook text and figures | [CC BY 4.0](LICENSES/CC-BY-4.0.txt) |

See `NOTICE` for details and third-party material.

## Automated evidence ≠ legal conformity
The release-decision engine (`crasme-gate`) returns one of three verdicts:
- **PASS:** every required scan completed; there is no blocking finding; every in-force mandatory obligation has reviewed evidence bound to *this* build; legal mappings are verified; approvals are valid. PASS means only that the build is **eligible for human conformity review**.
- **FAIL:** a known blocker was found, for example a KEV-listed component confirmed as affected, tampered evidence, or an obligation recorded as failed.
- **REVIEW_REQUIRED:** something is missing, failed, stale, unverified or needs a human decision.

The engine never determines legal conformity: `legal_conformity` is always `NOT_DETERMINED_BY_TOOL`. Risk scores are not an input. The shipped obligation catalogue is **legally unverified**, so out of the box the best possible verdict is REVIEW_REQUIRED (see `examples/demo-release/`).

```bash
crasme-gate --bundle examples/demo-release --policy examples/demo-policy.yaml --as-of 2027-12-20T12:00:00Z --out /tmp/decision.json   # → REVIEW_REQUIRED (exit code 2)
python tools/mutation_suite.py        # 69 seeded faults: false-green 0/69 (legacy v1.1: 63/69)
```
The demo uses a fixed assessment date, 20 Dec 2027, after the CRA's general application date (11 Dec 2027, Art. 71); the synthetic demo evidence is dated 19 Dec 2027. A fixed date keeps the example reproducible; at an earlier date the engine reports the later obligations as not yet in force.

`crasme-gate` exit codes: 0 PASS · 1 FAIL · 2 REVIEW_REQUIRED · 3 engine or configuration error (recorded as REVIEW_REQUIRED).

## New in 1.3.0: E9 release replay and completeness-aware gating
- **E9 (pre-registered, 10.5281/zenodo.23438234):** the gates are replayed on **144 real releases of 20 open-source IoT and network products**, date-filtered: only advisories, KEV listings and fixed versions published by each release date count (OSV, CISA KEV, registry data); OSV ranges, aliases and severity come from the cached record revision, so later edits apply with hindsight. Results: `experiments/e9_release_replay/results/run-39047161461/RESULTS.md`.
  - No assessable release shipped an already KEV-listed vulnerability (0/119).
  - 58% shipped a version-matched high or critical one.
  - Consecutive releases share a median of 53% of their components (Jaccard similarity 0.53).
  - The fail-safe engine passes no empty or invalid inventory, but does pass present-yet-incomplete ones (19/20).
- **E9-G (post hoc, exploratory):** `crasme/completeness.py` adds three inventory-completeness rules. Protocol: `experiments/e9_release_replay/E9G-PROTOCOL.md`; results: `results/e9g-posthoc/`.
- **Manual-validation kit:** `crasme/validation.py` and `tools/replay/validation.py` draw a seeded, blinded sample and compute Cohen's κ and precision. E9 result (pre-adjudication): two independent raters agreed on 17/30 high-severity matches, κ = 0.145 (95% bootstrap CI −0.032 to 0.370); labels and scorer output: https://doi.org/10.5281/zenodo.24217426.
- **New in 1.3.1 (post hoc, exploratory):** a coverage-threshold sweep and binary fail-closed comparators, `results/e9g-posthoc/sensitivity/`; eight valid-evidence controls (`python tools/valid_controls.py`); a second SBOM generator (Trivy, `results/e9g-posthoc/sensitivity-trivy/`); a protocol and packet generator for future held-out validation (`e9h_heldout/`, not yet frozen or run).
- **Reproducibility:** an offline re-run from the archived data cache reproduces the core result tables byte for byte (`tools/replay/run_replay.py`).

Quick replay demo on the bundled **synthetic** cache (no network needed):
```bash
python tools/replay/run_replay.py --e9 experiments/e9_release_replay \
    --cache tests/fixtures/e9_synthetic_cache.tar.gz --out /tmp/e9-demo --limit-products headscale,mosquitto
```

## What is new in v1.2
| Path | What it is |
|---|---|
| `crasme/gate.py`, `tools/ci_gate.py`, `policy.example.yaml`, `schemas/release_decision.schema.json` | Single release-decision engine |
| `crasme/scanstatus.py`, `tools/run_scan.py`, `automation/security-scan.v1.2.yml` | Fail-safe scanner status records and workflow |
| `tools/catalogue_review.py`, `data/cra_requirements_catalogue.csv` (v1.2.0) | Legal-review metadata and workflow |
| `templates/` (7 new) | Applicability, support period, security updates, substantial-modification log, Art. 14 record, EU DoC checklist, release approval |
| `docs/risk-scoring-guide.md`, `docs/evidence-data-governance.md` | Scoring anchors; evidence and privacy policy |
| `crasme/mutation.py`, `experiments/e4_e7_gate_mutation/`, notebook 07 | Seeded-fault evaluation |
| `crasme/e3.py`, `experiments/e3_rater_study/` | E3 allocation and pre-registered analysis |
| `docs/v1.2-implementation-status.md` | Status of every recommendation, including what still needs humans |

## Added in v1.1
| Path | What it is |
|---|---|
| `REVIEW-v1.0-findings.md` | 16 review findings on v1.0 (incl. wrong Annex I letters, unpinned CI actions) with status |
| `CRA-SME-Risk-and-Evidence-Calculator-v1.2.xlsx` | Corrected 46-row Evidence Matrix with legal status, uncertainty + exploitation + gate columns, Scoring anchors, Provenance sheet |
| `data/cra_requirements_catalogue.csv` | Machine-readable obligation catalogue (source of the matrix) |
| `crasme/` | Tested Python core used by notebooks, CI and experiments |
| `schemas/trace_unit.schema.json` | Traceability-unit JSON Schema (concept note §5) |
| `automation/security-scan.v1.2.yml` | SHA-pinned evidence workflow (v1.2: fail-safe, single decision) |
| `experiments/` | Protocols E1–E8, pre-registration, interview guide, data templates, E1 pilot results |
| `notebooks/` | Seven executed Jupyter notebooks (risk sensitivity, inter-rater, SBOM/scanner, traceability, Art. 14 tabletop, pilot analysis, gate mutation) |
| `tests/` | pytest suite (`pip install -e ".[test]" && pytest`; without the `test` extra, tests needing statsmodels fail) |
| `comparison/` | Existing-solutions landscape and verified related-work list |

Synthetic data is always labelled as such; only `experiments/e1_sbom_benchmark/pilot-results/` contains real tool output.

## Contents (v1.0 practitioner kit, retained)
- `docs/CRA-SME-Implementation-Playbook-v1.0.docx` — 12-week practical playbook
- `CRA-SME-Risk-and-Evidence-Calculator.xlsx` — v1.0 workbook (kept unchanged for comparison; use v1.1)
- `templates/` — templates for classification, threat model, risk acceptance, CVD policy, Annex II/VII and incident reporting
- `automation/security-scan.yml` — v1.0 starter job (superseded: uses mutable action tags, see F-07)
- `automation/scripts/generate_sbom.sh` — reproducible example command
- `examples/` — fictitious sample inputs, NOT an assurance claim

## First steps
1. Copy directory to a restricted project repository; assign the responsible product owner.
2. Open workbook START HERE; replace/delete **DEMO-** rows.
3. Fill Products scope and classification memo; check Annex III/IV, exemptions and conformity route.
4. Complete threat model and Risk Register; justify scores and financial assumptions.
5. Map Annex I/II/VII obligations to controls and evidence; mark inapplicable only with recorded rationale.
6. Adapt scanning workflow to your build, repository permissions, licensing and data handling; verify tool outputs manually.
7. Set up CVD intake, reportability triage and reporting escalation with on-call coverage.
8. Review technical file and conformity path before product release.

**Important dates (Art. 71):** Chapter IV (notified bodies) applies since 11 June 2026; Article 14 notifications apply since 11 September 2026; the CRA's general application is 11 December 2027. In-scope products already available on the EU market may have reporting duties even before the main application date. See official sources below.

**Official sources:**
- https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng
- https://digital-strategy.ec.europa.eu/en/policies/cra-summary
- https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- https://digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation
- https://digital-strategy.ec.europa.eu/en/library/commission-publishes-new-guidance-support-timely-cyber-resilience-act-implementation

**Scope and limitation:** Illustrative threat scoring and financial estimates are not prescribed by the CRA. A compliance matrix is an aid to evaluation, not a replacement for reviewing full Annex I and legal obligations. Scanning requires permissions; run only on assets you own or are authorized to test.

## Repository map (additions for publication)
`CITATION.cff`, `.zenodo.json` and `codemeta.json` hold the citation and archive metadata. `LICENSES/` and `NOTICE` hold the licences. `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `SECURITY.md` cover governance. `.github/` has CI (SHA-pinned), Dependabot and issue/PR templates. `docs/background/` holds the research concept note and the CRA state-of-play summary. `docs/RELEASING.md` explains how to publish a release on GitHub and Zenodo.
