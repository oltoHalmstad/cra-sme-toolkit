# E9-G with a second independent SBOM generator: Trivy 0.69.3 (POST HOC, EXPLORATORY; added in 1.3.1)

This folder repeats the coverage-threshold sweep with Trivy instead of the archived Syft SBOMs. The inputs are the same registered run 39047161461, and the completeness rules and E9-G fault generator are unchanged. The registered rules (threshold 0.50, Syft) are not changed.

| File | What it is |
|---|---|
| `trivy-sboms.tar.gz` | 144 CycloneDX SBOMs, one per release commit (`tools/replay/second_generator.sh`; Trivy 0.69.3, official Linux-64bit release, SHA-256 1816b632…8b75, `--offline-scan`). |
| `sboms.sha256`, `run-log.tsv`, `trivy-version.txt` | Per-file hashes, per-release status (144/144 ok) and the tool version of the archived run (first version of the script, without the commit check). |
| `run-log-rerun.tsv` | A second, complete scan on 21 Dec 2026 with the hardened script: Trivy 0.69.3 confirmed, all 144 checkouts verified at the expected commit and clean (reused from the first run), 144/144 ok. Its SBOMs differ from the archived ones only in timestamps and serial numbers; the component lists are identical, and `threshold_sweep.csv`, `generator_pairs.csv` and `generator_summary.csv` reproduce byte for byte. The archived SBOMs remain the reference. |
| `threshold_sweep.csv`, `input_check.txt` | `e9g_sensitivity.py --format cyclonedx --skip-repro-check` on these SBOMs (144/144 present). |
| `generator_pairs.csv`, `generator_summary.csv` | `e9g_generator_compare.py`: per-release Syft vs Trivy names in the declared ecosystem, whether the cross-check can run, and coverage. |

Summary (Syft in brackets):
- Natural incomplete releases passing: 0/24 at every threshold (0/24).
- Complete-lockfile releases sent to review: 0/26 at every threshold (0/26 up to 0.60, 4/26 from 0.70).
- The cross-check can run on 95/144 releases (110/144). Trivy reports no npm components for Homebridge (8 releases; cause not investigated) and no Python components for Frigate (7 releases; it does not read `requirements-wheels.txt`).
- Seeded removal of half the components passes 18/26 at 0.50 and 8/26 at 0.60 or more (12/26 and 0/26). All 8 remaining passes are in releases where Trivy's cross-check cannot run.
- Where both cross-checks can run (95 releases), they reach the same decision at 0.50 in 87. The 8 differences are all Home Assistant releases: Syft lists about 1,100 PyPI names (including integration dependencies installed on demand), Trivy about 50.

Reproduce (needs network access to github.com for the checkouts, and Trivy on PATH):
```bash
bash tools/replay/second_generator.sh /tmp/trivy-sboms /tmp/e9-checkouts
python tools/replay/e9g_sensitivity.py --independent /tmp/trivy-sboms --format cyclonedx --skip-repro-check --out <dir>
python tools/replay/e9g_generator_compare.py --syft <archived opencra dir> --second /tmp/trivy-sboms --label trivy-0.69.3 --out <dir>
```
Offline re-analysis: extract `trivy-sboms.tar.gz` and run the last two commands.
