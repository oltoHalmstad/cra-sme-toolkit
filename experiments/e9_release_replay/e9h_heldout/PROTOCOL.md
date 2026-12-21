# E9-H: held-out validation of the completeness rules (protocol)

**Status: FINAL TEXT, NOT YET FROZEN, NOT RUN.** Nothing in this folder is a result. `PROTOCOL.sha256` holds the SHA-256 of this file as prepared. To freeze: commit this file unchanged (the hash must still match), record the commit hash and UTC time below in a *second* commit, and (recommended) deposit the frozen file on Zenodo or OSF. Only an external deposit made before any labelling or gate run may be called a pre-registration. Changes after freezing are deviations (§9).

**Disclosure.** To prepare the labelling packets, the selection rule (§3) was run on 21 Dec 2026, before freezing, and lockfile inventories were extracted for the selected releases. No gate decision, completeness-rule output, independent SBOM or label has been produced for these releases.

- Frozen at commit: `<hash>` · UTC time: `<time>` · External registration: `<DOI or "none">`

## 1. Question
Do the E9-G completeness rules (C1–C3 in `crasme/completeness.py` as released in v1.3.0: coverage threshold 0.50, at least 10 independent components) prevent PASS on inventories that independent assessors judge incomplete, in releases that played no part in developing the rules, and at what review cost?

## 2. Frozen rules and gates
- **G2** = v1.2 engine (`crasme.gate`, `scope="security"`), as in the registered E9 run.
- **G3** = G2 + C1–C3 at 0.50 with the independent Syft SBOM. No rule or threshold change after freezing.
- Secondary, descriptive only: thresholds 0.25, 0.60, 0.75 and 0.90; C3 with Trivy 0.69.3 as the independent SBOM instead of Syft.

## 3. Sample (split T: later releases of the 20 E9 products)
- **Rule:** stable tags (E9 pattern or the product's `tag_pattern`); release date = committer date of the tagged commit (UTC); window **2026-10-01 to 2026-12-15** inclusive; per product and calendar month, the latest-dated stable tag (at most 3 per product). Implemented by `tools/replay/e9h_select.py`; output `heldout_releases.csv`.
- **Exclusions:** any tag or commit in the 144 E9 releases (`../releases.csv`).
- **Result of the rule (re-run after freezing and compare all 47 product/tag/commit keys):** 47 releases of 20 products, 47 distinct commits, none shared with the 144 E9 releases. Any discrepancy is investigated and reported; no replacement is chosen on the basis of outcomes.
- **Inventories:** 33 from committed lockfiles (`tools/replay/extract_inventory.py`); 10 pending resolution in CI with the E9 settings (Maven 5, rebar3 3, pip 2; workflow `e9h-resolve`); 4 with no package manifest (C), which receive the E9 Syft fallback in the same workflow. All are written to `inventories/` in this folder, never to the E9 inventories.
- **Exclusions after freezing:** a release whose inventory cannot be produced is marked `excluded = yes` with `exclusion_reason` in `heldout_releases.csv` in a dated commit and listed in §9; it is reported with its count and excluded from the endpoints.
- **Unseen products (split U)** are not part of this protocol. They need their own selection rule, fixed and frozen before any product is screened.
- **Sample size:** fixed by the rule; no extension of the window after any outcome is seen. With few adjudicated `INCOMPLETE` inventories the primary endpoint is descriptive (counts with Wilson 95% CIs). Example: 0 false PASS out of 10 gives an upper bound of 28%.

## 4. Reference labels (independent of the rules)
- **Definition.** An inventory is `COMPLETE` if it lists the third-party packages that the release's primary deliverable ships or loads at run time, across every package ecosystem that deliverable uses. Minor omissions are allowed: dev/test-only tools, optional plug-ins not in the default build, and the OS base image. It is `INCOMPLETE` if a whole ecosystem, a bundled or vendored dependency set, or a substantial share (as a guide, about a fifth or more) of the shipped third-party packages is missing. Use `UNDETERMINED` if the available build records do not allow a judgement.
- **Assessors.** Two assessors (A and B) label independently, from the source tree at the release commit, its build files and CI build records, release artefacts and documentation. Use the packets from `tools/replay/e9h_packets.py` (instructions in `ASSESSOR-INSTRUCTIONS.md`).
- **Blinding.** Assessors see the gate's inventory and the build-file listing. They do not see gate decisions, C1–C3 output, any independent SBOM (Syft or Trivy), or each other's labels. Rows are in an assessor-specific seeded order (seeds 2027 and 2028).
- **Records.** One record per assessor per release: `product_id, tag, commit_sha, assessor (A or B), label`. A blank label means the form is pending. Disagreements, including one `UNDETERMINED` against a definite label, are adjudicated by a third person in a separate file with `assessor = ADJUDICATED`, `label` and a non-empty `reason`. Both original votes are kept. Adjudication never replaces a missing vote. Two `UNDETERMINED` votes stay `UNDETERMINED`.
- **Agreement.** Report raw agreement, the number of matched A/B pairs and unweighted Cohen's κ before adjudication, on eligible (non-excluded) releases, with `UNDETERMINED` as a third category. κ is reported as undefined (null) when there are no pairs or expected agreement is 1.
- **What labels are never derived from:** C1–C3, the independent SBOMs, or gate decisions.
- **Order of steps.** Both forms and all adjudication records are complete and archived with SHA-256 before G2 or G3 is run on the held-out releases.

## 5. Inputs and execution
1. Inventories: `tools/replay/extract_inventory.py` (lockfiles). Products without a committed lock are resolved in the `e9-replay` workflow (`resolve` job) with the same settings as E9.
2. Independent SBOMs: Syft from `anchore/sbom-action/download-syft` v0.24.0, the same pin as E9. Secondary: Trivy 0.69.3 via `tools/replay/second_generator.sh e9h_heldout/heldout_releases.csv <separate output dir>`, which checks the Trivy version and every checkout's commit.
3. OSV, KEV and registry data: fetched in CI with timestamps (`tools/replay/fetch_data.py`) and archived with SHA-256 before analysis. Date filtering follows E9: an advisory counts if published at or before the release time and not withdrawn; a KEV listing counts if its dateAdded is not later; a fix counts if it was published by then.
4. Run G2 and G3 on identical inputs (`run_replay.py`, `e9g_completeness.py`). Archive tool versions, input hashes, the advisory snapshot and per-release decisions in `heldout_decisions.csv`, one row per non-excluded release, with columns `product_id, tag, commit_sha, G2, G3, unfetched_packages (required nonnegative integer from release_metrics.csv), independent_sbom_present (True/False), n_independent` (unique names in the declared ecosystem; blank when the product has none). Decisions are `PASS`, `REVIEW_REQUIRED` or `FAIL`.

## 6. Endpoints (counts, denominators, Wilson 95% CIs; product-cluster bootstrap where ≥ 5 products contribute)
1. **Primary:** false PASS among adjudicated `INCOMPLETE` inventories, G2 vs G3.
2. Among `COMPLETE` inventories that G2 passes: G3 = REVIEW_REQUIRED (additional review, the review burden); G3 = FAIL is reported separately.
3. Overall REVIEW_REQUIRED rate, G2 vs G3.
4. Releases where the cross-check cannot run, by reason: independent SBOM missing, fewer than 10 components, or no declared package ecosystem. These are reported separately, and completeness is never inferred from them.

Zero denominators give undefined (null) rates. All endpoints are computed by `tools/replay/e9h_analyze.py --manifest heldout_releases.csv --labels labels_A.csv labels_B.csv adjudication.csv --decisions heldout_decisions.csv --final --out e9h-results`. With `--final`, the script refuses to run while any vote is missing, any disagreement is unresolved or any decision is missing; without it, it writes a draft diagnostic that is not a result.

## 7. Missing data
`UNDETERMINED` final labels and releases with unfetched data (`unfetched_packages > 0`) are excluded from endpoints 1–2 and reported with counts. Missing votes, unresolved disagreements, undetermined cases and excluded inventories are reported separately. There is no imputation.

## 8. Reporting
Registered E9, exploratory E9-G and held-out E9-H results go in separate tables, with the Syft and Trivy variants side by side and the secondary thresholds labelled descriptive.

## 9. Deviations
List every change after freezing, with date and reason.
