# E9-G sensitivity analyses (POST-HOC, EXPLORATORY; added in 1.3.1)

Both analyses were defined **after** the registered run and the E9-G experiment, use only archived data of registered run 39047161461, and must be reported as exploratory. Neither changes the registered rules (threshold 0.50).

| File | Script | What it shows |
|---|---|---|
| `threshold_sweep.csv` | `tools/replay/e9g_sensitivity.py` | C3 coverage threshold 0.25–0.90: incomplete releases passing (n = 24), unnecessary review on complete controls that G2 passes (n = 26), seeded false PASS (n = 130; and for 50% removal, n = 26). Reproduces the published E9-G decisions at 0.50 (checked by the script). |
| `failclosed_summary.csv`, `failclosed_per_release.csv` | `tools/replay/e9_failclosed.py` | Two binary fail-closed comparators (FC-any, FC-high) next to the engine and the CVSS ≥ 7 gate on the 144 releases. |

Summary:
- No incomplete release passes at any threshold; thresholds ≥ 0.70 add 4/26 unnecessary reviews; 50% removal passes 12/26 at 0.50 and 0/26 at 0.60. The cross-check can run on 110/144 releases.
- FC-any blocks 105/144 and still passes 13/20 declared-incomplete inventories; FC-high blocks 75/144 and passes 19/20 (as does the engine). Failing closed on missing data does not detect present-but-incomplete inventories.

Input check: `input_check.txt` records that all 144 independent SBOMs were present (0 missing); the script aborts on missing files unless `--allow-missing` is given.

Second independent generator (Trivy 0.69.3): see `../sensitivity-trivy/`.

Not done yet: the held-out evaluation. The protocol, the rule-based selection of 47 later releases and the blinded packet builder are in `experiments/e9_release_replay/e9h_heldout/`. The protocol is to be frozen before labelling starts and before any gate is run on these releases.
