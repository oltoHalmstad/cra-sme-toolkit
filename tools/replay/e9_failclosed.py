"""Binary fail-closed comparators on the registered E9 run (POST-HOC, EXPLORATORY; added in 1.3.1).

Uses only the archived per-release results (release_metrics.csv); no new data.
  FC-any : block if inventory missing/invalid, any package unfetched, any match undecidable, or any known vulnerability
  FC-high: same, but block only on known HIGH/CRITICAL vulnerabilities

    python tools/replay/e9_failclosed.py --out experiments/e9_release_replay/results/e9g-posthoc/sensitivity
"""
import argparse, csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INCOMPLETE = ("no-package-manifest", "resolve-in-ci (rebar3")


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); a = ap.parse_args(argv)
    M = list(csv.DictReader(open(ROOT / "experiments/e9_release_replay/results/run-39047161461/release_metrics.csv")))
    missing = lambda m: m["inventory_ok"] != "True" or int(m["unfetched_packages"]) > 0 or int(m["undecidable"]) > 0  # noqa: E731
    gates = {"FC-any": lambda m: "FAIL" if missing(m) or int(m["known_vulns"]) > 0 else "PASS",
             "FC-high": lambda m: "FAIL" if missing(m) or int(m["known_high"]) > 0 else "PASS",
             "crasme_v1_2": lambda m: m["gate_crasme_v1_2"], "cvss7": lambda m: m["gate_cvss7"]}
    empty = [m for m in M if m["inventory_ok"] != "True"]
    declared = [m for m in M if m["inventory_status"].startswith(INCOMPLETE) and m["inventory_ok"] == "True"]
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    with open(out / "failclosed_per_release.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n"); w.writerow(["product_id", "tag", *gates, "crasme_reasons"])
        for m in M:
            w.writerow([m["product_id"], m["tag"], *(g(m) for g in gates.values()), m["crasme_reasons"]])
    with open(out / "failclosed_summary.csv", "w", newline="") as fh:
        w = csv.writer(fh, lineterminator="\n"); w.writerow(["gate", "not_pass", "n", "pass_on_empty_invalid", "n_empty", "pass_on_declared_incomplete", "n_declared"])
        for k, g in gates.items():
            row = [k, sum(g(m) != "PASS" for m in M), len(M), sum(g(m) == "PASS" for m in empty), len(empty),
                   sum(g(m) == "PASS" for m in declared), len(declared)]
            w.writerow(row); print(row)


if __name__ == "__main__":
    main()
