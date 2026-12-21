"""E9-G sensitivity (POST-HOC, EXPLORATORY; added in 1.3.1).

Re-evaluates the C3 coverage threshold (0.25-0.90) with the toolkit's own completeness rules and the
E9-G fault generator, on the archived inventories and independent Syft SBOMs of registered run 39047161461.
G2 decisions are taken from the archived E9-G CSVs (G2 does not depend on the threshold), so no OSV
cache is needed. At 0.50 the script must reproduce the published E9-G decisions; it stops otherwise.

    git archive origin/e9-results-run-39047161461 e9-results/opencra | tar -x -C /tmp/e9b
    python tools/replay/e9g_sensitivity.py --independent /tmp/e9b/e9-results/opencra \
        --out experiments/e9_release_replay/results/e9g-posthoc/sensitivity
"""
import argparse, csv, json, random, sys, tarfile, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(Path(__file__).resolve().parent))
import yaml  # noqa: E402
from crasme import completeness as C, replay as R  # noqa: E402
import e9g_completeness as G  # noqa: E402

THRESHOLDS = [0.25, 0.30, 0.40, 0.50, 0.60, 0.70, 0.75, 0.80, 0.90]
TB_PARTIAL = ("v3.9", "v3.9.1", "v4.0.1", "v4.2")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--independent", required=True, help="directory with one independent SBOM per release")
    ap.add_argument("--format", choices=["opencra", "cyclonedx"], default="opencra",
                    help="opencra: <product>-<tag>.opencra.json (archived Syft SBOMs); cyclonedx: <product>-<tag>.cdx.json (e.g. a second generator)")
    ap.add_argument("--allow-missing", action="store_true", help="continue if independent SBOM files are absent (reported, never treated as ineligible)")
    ap.add_argument("--skip-repro-check", action="store_true", help="for a second generator: do not require the published E9-G decisions at 0.50")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    E = ROOT / "experiments/e9_release_replay"; Rd = E / "results/run-39047161461"; PH = E / "results/e9g-posthoc"
    IND, out = Path(a.independent), Path(a.out); out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp())
    with tarfile.open(Rd / "inventories-as-run.tar.gz") as t:
        t.extractall(tmp, filter="data")

    def load(pid, tag):
        f = tmp / "inventories" / pid / f"{tag}.csv"
        return [] if not f.exists() else [R.Pkg(r["ecosystem"], r["name"], r["version"], r["dev"] == "True") for r in csv.DictReader(open(f))]

    def ind_file(pid, tag):
        return IND / (f"{pid}-{tag}.opencra.json" if a.format == "opencra" else f"{pid}-{tag}.cdx.json")

    def independent(pid, tag):
        f = ind_file(pid, tag)
        if not f.exists():
            return []
        doc = json.loads(f.read_text())
        comps = doc["sbom"]["components"] if a.format == "opencra" else doc.get("components", [])
        return [k for k in (C.purl_key(c.get("purl") or "") for c in comps) if k]

    eco_of = {p["id"]: p["ecosystem"] for p in yaml.safe_load(open(E / "products.yaml"))["products"]}
    M = {(m["product_id"], m["tag"]): m for m in csv.DictReader(open(Rd / "release_metrics.csv"))}
    natA = {(r["product_id"], r["tag"]): r for r in csv.DictReader(open(PH / "e9g_natural.csv"))}
    seedA = {(r["product_id"], r["tag"], r["fault"]): r for r in csv.DictReader(open(PH / "e9g_seeded.csv"))}
    # input check: every registered release must have its independent SBOM file; absent files are reported
    # separately and are never counted as "ineligible" (fewer than MIN_INDEPENDENT components)
    missing = [f"{pid} {tag}" for (pid, tag) in M if not ind_file(pid, tag).exists()]
    (out / "input_check.txt").write_text(f"releases in release_metrics.csv: {len(M)}\nindependent SBOM files present: "
                                         f"{len(M) - len(missing)}\nmissing: {len(missing)}\n" + "".join(m + "\n" for m in missing))
    print(f"independent SBOMs present for {len(M) - len(missing)}/{len(M)} releases")
    if missing and not a.allow_missing:
        raise SystemExit("missing independent SBOMs (see input_check.txt); rerun with --allow-missing to continue, "
                         "but do not report the result as a full reproduction")
    rows, saved = [], C.COVERAGE_MIN
    try:
        for th in THRESHOLDS:
            C.COVERAGE_MIN = th
            nat, evaluable = [], 0
            for (pid, tag), m in M.items():
                ind = independent(pid, tag)
                eco = C.DECLARED_ECO.get(eco_of[pid])
                evaluable += bool(eco) and len({n for e, n in ind if e == eco}) >= C.MIN_INDEPENDENT
                reasons = C.check(load(pid, tag), m["inventory_status"], eco_of[pid], ind)
                nat.append({"pid": pid, "tag": tag, "status": m["inventory_status"], "ok": m["inventory_ok"],
                            "G2": m["gate_crasme_v1_2"], "G3": G.g3(m["gate_crasme_v1_2"], reasons)})
            if th == 0.50 and not a.skip_repro_check and not missing:
                bad = [r for r in nat if natA[(r["pid"], r["tag"])]["G3"] != r["G3"]]
                if bad:
                    raise SystemExit(f"does not reproduce published E9-G at 0.50: {len(bad)} releases differ")
            ki = [r for r in nat if (r["status"].startswith(C.INCOMPLETE_METHODS) and r["ok"] == "True")
                  or (r["pid"] == "thingsboard" and r["tag"] in TB_PARTIAL)]
            ctrl_pass = [r for r in nat if r["status"] == "lockfile" and r["G2"] == "PASS"]
            rng, seeded = random.Random(G.SEED), []
            for r in ctrl_pass:
                c = natA[(r["pid"], r["tag"])]; inv = load(r["pid"], r["tag"]); ind = independent(r["pid"], r["tag"])
                for f in G.FAULTS:
                    mut = G.mutate(f, inv, C.DECLARED_ECO.get(eco_of[r["pid"]]), rng)
                    if mut is None:
                        continue
                    reasons = C.check(mut, c["inventory_status"], eco_of[r["pid"]], ind)
                    seeded.append((f, G.g3(seedA[(r["pid"], r["tag"], f)]["G2"], reasons)))
            f1 = [g for f, g in seeded if f == "F1_remove50"]
            rows.append({"threshold": th, "incomplete_pass": sum(r["G3"] == "PASS" for r in ki), "incomplete_n": len(ki),
                         "unnecessary_review": sum(r["G3"] != "PASS" for r in ctrl_pass), "controls_n": len(ctrl_pass),
                         "review_all": sum(r["G3"] == "REVIEW_REQUIRED" for r in nat), "releases_n": len(nat),
                         "seeded_false_pass": sum(g == "PASS" for f, g in seeded), "seeded_n": len(seeded),
                         "remove50_false_pass": sum(g == "PASS" for g in f1), "remove50_n": len(f1),
                         "crosscheck_evaluable": evaluable, "independent_missing": len(missing)})
    finally:
        C.COVERAGE_MIN = saved
    with open(out / "threshold_sweep.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    for r in rows:
        print(r)


if __name__ == "__main__":
    main()
