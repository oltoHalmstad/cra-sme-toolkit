"""E9-G: paired comparison of two independent SBOM generators (POST-HOC, EXPLORATORY; added in 1.3.1).

For each of the 144 registered E9 releases, compares the archived Syft SBOM with a second generator's
CycloneDX SBOM (e.g. Trivy, from tools/replay/second_generator.sh) in the product's declared ecosystem:
number of unique normalised names, whether the C3 cross-check can run (>= MIN_INDEPENDENT names), and the
gate inventory's coverage under each. Writes generator_pairs.csv and generator_summary.csv.

    python tools/replay/e9g_generator_compare.py --syft <dir of *.opencra.json> --second <dir of *.cdx.json> \
        --label trivy-0.69.3 --out experiments/e9_release_replay/results/e9g-posthoc/sensitivity-trivy
"""
import argparse, csv, json, sys, tarfile, tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import yaml  # noqa: E402
from crasme import completeness as C, replay as R  # noqa: E402


def names(path: Path, opencra: bool):
    if not path.exists():
        return None
    doc = json.loads(path.read_text())
    comps = doc["sbom"]["components"] if opencra else doc.get("components", [])
    return [k for k in (C.purl_key(c.get("purl") or "") for c in comps) if k]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--syft", required=True)
    ap.add_argument("--second", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    E = ROOT / "experiments/e9_release_replay"; Rd = E / "results/run-39047161461"
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp())
    with tarfile.open(Rd / "inventories-as-run.tar.gz") as t:
        t.extractall(tmp, filter="data")
    eco_of = {p["id"]: p["ecosystem"] for p in yaml.safe_load(open(E / "products.yaml"))["products"]}
    rows = []
    for m in csv.DictReader(open(Rd / "release_metrics.csv")):
        pid, tag = m["product_id"], m["tag"]
        f = tmp / "inventories" / pid / f"{tag}.csv"
        inv = [] if not f.exists() else [R.Pkg(r["ecosystem"], r["name"], r["version"], r["dev"] == "True") for r in csv.DictReader(open(f))]
        eco = C.DECLARED_ECO.get(eco_of[pid])
        row = {"product_id": pid, "tag": tag, "declared_ecosystem": eco or "none", "inventory_status": m["inventory_status"]}
        for lab, d, opencra in (("syft", a.syft, True), ("second", a.second, False)):
            ind = names(Path(d) / (f"{pid}-{tag}.opencra.json" if opencra else f"{pid}-{tag}.cdx.json"), opencra)
            if ind is None:
                row.update({f"{lab}_present": False, f"{lab}_n_eco": "", f"{lab}_evaluable": False, f"{lab}_coverage": ""})
                continue
            n = len({nm for e, nm in ind if e == eco}) if eco else 0
            cov, _ = C.coverage(inv, ind, eco) if eco else (None, 0)
            row.update({f"{lab}_present": True, f"{lab}_n_eco": n, f"{lab}_evaluable": bool(eco) and n >= C.MIN_INDEPENDENT,
                        f"{lab}_coverage": "" if cov is None else round(cov, 3)})
        rows.append(row)
    with open(out / "generator_pairs.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    by = defaultdict(list)
    for r in rows:
        by[r["product_id"]].append(r)
    summ = []
    for pid, rs in by.items():
        summ.append({"product_id": pid, "declared_ecosystem": rs[0]["declared_ecosystem"], "releases": len(rs),
                     "syft_evaluable": sum(r["syft_evaluable"] for r in rs), "second_evaluable": sum(r["second_evaluable"] for r in rs),
                     "syft_median_n_eco": sorted(r["syft_n_eco"] or 0 for r in rs)[len(rs) // 2],
                     "second_median_n_eco": sorted(r["second_n_eco"] or 0 for r in rs)[len(rs) // 2],
                     "both_evaluable_flag_agree": sum(r["syft_evaluable"] and r["second_evaluable"] and
                                                      ((r["syft_coverage"] < C.COVERAGE_MIN) == (r["second_coverage"] < C.COVERAGE_MIN)) for r in rs),
                     "both_evaluable": sum(r["syft_evaluable"] and r["second_evaluable"] for r in rs)})
    with open(out / "generator_summary.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summ[0]), lineterminator="\n"); w.writeheader(); w.writerows(summ)
    tot = lambda k: sum(s[k] for s in summ)  # noqa: E731
    print(f"{a.label}: evaluable syft {tot('syft_evaluable')}/144, second {tot('second_evaluable')}/144; "
          f"both {tot('both_evaluable')}, same C3 flag at {C.COVERAGE_MIN} in {tot('both_evaluable_flag_agree')}")
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()
