"""Valid-evidence controls for the seeded-fault suite (added in 1.3.1).

Builds fault-free SYNTHETIC bundles that differ in product, version, build, evidence age, scope and build
binding, each with an expected decision fixed in CONTROLS below *before* evaluation, and records the
decision of the engine and of the legacy v1.1 gate. All bundles come from the same synthetic generator
(crasme/demo.py), so they test the engine's logic on valid inputs; they do not estimate a real-world
false-block rate.

    python tools/valid_controls.py --out experiments/e4_e7_gate_mutation/valid_controls
"""
import argparse, csv, json, sys, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import crasme.demo as demo  # noqa: E402
from crasme.gate import evaluate  # noqa: E402
from crasme.mutation import legacy_v11_decision  # noqa: E402

T0 = datetime(2027, 12, 20, 12, 0, tzinfo=timezone.utc)
SCAN_DONE = datetime(2027, 12, 19, 10, 1, tzinfo=timezone.utc)
# id, description, product overrides, as_of, scope, bind_build_and_product, expected decision
CONTROLS = [
    ("VC01", "reference bundle (as in the mutation suite)", {}, T0, "full", False, "PASS"),
    ("VC02", "other product, version and build", {"product_id": "DEMO-002", "product_version": "2.0.0", "build_sha": "a1b2c3d4" * 5,
                                                   "artifact_digest": "sha256:" + "cd" * 32}, T0, "full", False, "PASS"),
    ("VC03", "third product, version and build", {"product_id": "DEMO-003", "product_version": "0.9.1", "build_sha": "0f1e2d3c" * 5,
                                                   "artifact_digest": "sha256:" + "ef" * 32}, T0, "full", False, "PASS"),
    ("VC04", "assessed 30 min after the last approval", {}, datetime(2027, 12, 19, 13, 0, tzinfo=timezone.utc), "full", False, "PASS"),
    ("VC05", "vulnerability and KEV scans 6.9 days old (limit 7)", {}, SCAN_DONE + timedelta(days=6.9), "full", False, "PASS"),
    ("VC06", "decision bound to the expected build and product", {}, T0, "full", True, "PASS"),
    ("VC07", "security-only scope (research replay)", {}, T0, "security", False, "PASS"),
    ("VC08", "other product, security-only scope", {"product_id": "DEMO-002", "product_version": "2.0.0", "build_sha": "a1b2c3d4" * 5,
                                                     "artifact_digest": "sha256:" + "cd" * 32}, T0, "security", False, "PASS"),
]


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); a = ap.parse_args(argv)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    rows, saved = [], dict(demo.PRODUCT)
    try:
        for cid, desc, over, as_of, scope, bind, expected in CONTROLS:
            demo.PRODUCT.clear(); demo.PRODUCT.update(saved, **over)
            with tempfile.TemporaryDirectory() as td:
                b, cat, pol, _ = demo.build_baseline(Path(td) / cid)
                prod = json.loads((b / "product.json").read_text())
                d = evaluate(b, pol, as_of, cat, expect_build=prod["build_sha"] if bind else None,
                             expect_product=prod["product_id"] if bind else None, scope=scope)
                legacy = legacy_v11_decision(b)
            rows.append({"control": cid, "description": desc, "product_id": prod["product_id"], "as_of": as_of.isoformat(),
                         "scope": scope, "expected": expected, "engine": d["decision"],
                         "engine_reasons": " ".join(r for r in d["reasons"] if r != "SCOPE_SECURITY_ONLY"),
                         "legacy_v11": legacy, "matches_expected": d["decision"] == expected})
    finally:
        demo.PRODUCT.clear(); demo.PRODUCT.update(saved)
    with open(out / "valid_controls.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    n = len(rows)
    summary = {"controls": n, "engine_PASS": sum(r["engine"] == "PASS" for r in rows),
               "engine_REVIEW_REQUIRED": sum(r["engine"] == "REVIEW_REQUIRED" for r in rows),
               "engine_FAIL": sum(r["engine"] == "FAIL" for r in rows),
               "legacy_v11_PASS": sum(r["legacy_v11"] == "PASS" for r in rows),
               "matches_expected": sum(r["matches_expected"] for r in rows)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    for r in rows:
        print(r["control"], r["expected"], r["engine"], r["engine_reasons"], r["legacy_v11"])
    print(summary)
    return 0 if summary["matches_expected"] == n else 1


if __name__ == "__main__":
    raise SystemExit(main())
