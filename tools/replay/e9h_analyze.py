"""E9-H endpoints (held-out validation of the completeness rules). NOT RUN: no held-out labels or decisions exist yet.

Implements experiments/e9_release_replay/e9h_heldout/PROTOCOL.md §4-§7.

Inputs
  --manifest   heldout_releases.csv: product_id, tag, commit_sha, excluded (yes/no), exclusion_reason
  --labels     one or more CSVs with product_id, tag, commit_sha, assessor, label [, reason].
               assessor is one of the independent assessors (default A, B) or ADJUDICATED.
               A blank label means the form is not filled in yet (pending), not a vote.
  --decisions  (optional in draft mode) heldout_decisions.csv: product_id, tag, commit_sha, G2, G3,
               unfetched_packages (nonnegative integer), independent_sbom_present (True/False), n_independent (declared-ecosystem names; blank if none)
  --final      reject unresolved records (missing votes, unresolved disagreements, missing decisions).
               Without --final the output is a DRAFT diagnostic and must not be reported as a result.

    python tools/replay/e9h_analyze.py --manifest experiments/e9_release_replay/e9h_heldout/heldout_releases.csv \
        --labels labels_A.csv labels_B.csv adjudication.csv --decisions heldout_decisions.csv --final --out e9h-results

Rules
  * Two matching valid labels from the independent assessors establish the label (two UNDETERMINED stay UNDETERMINED).
  * Different labels need an ADJUDICATED record with a reason; the original votes are kept.
  * Adjudication never replaces a missing independent vote.
  * Agreement (raw and unweighted Cohen's kappa) uses matched A/B votes on eligible releases before adjudication;
    UNDETERMINED is a category of its own. kappa is null (undefined) when there are no pairs or expected agreement is 1.
  * Endpoint 2 counts G2 = PASS and G3 = REVIEW_REQUIRED on COMPLETE releases; G3 = FAIL is reported separately.
  * Zero denominators give null rates. Product-cluster bootstrap intervals only when >= 5 products contribute.
"""
import argparse
import csv
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from crasme.validation import wilson as wilson_ci  # noqa: E402

LABELS = ("COMPLETE", "INCOMPLETE", "UNDETERMINED")
DECISIONS = ("PASS", "REVIEW_REQUIRED", "FAIL")
ADJ = "ADJUDICATED"
MIN_CLUSTERS = 5
SEED = 2027
MIN_INDEPENDENT = 10


class InputError(ValueError):
    """Invalid or inconsistent input: never silently corrected."""


def _rd(paths):
    rows = []
    for p in paths:
        with open(p, newline="", encoding="utf-8") as f:
            for i, r in enumerate(csv.DictReader(f), 2):
                rows.append({**{k: (v or "").strip() for k, v in r.items() if k}, "_src": f"{p}:{i}"})
    return rows


def load_manifest(rows):
    man = {}
    for r in rows:
        k = (r["product_id"], r["tag"])
        if k in man:
            raise InputError(f"duplicate release in manifest: {k}")
        if r.get("excluded", "no") not in ("yes", "no"):
            raise InputError(f"{r['_src']}: excluded must be yes/no")
        man[k] = r
    return man


def _check_id(r, man):
    k = (r.get("product_id", ""), r.get("tag", ""))
    if k not in man:
        raise InputError(f"{r['_src']}: unexpected release {k} (not in manifest)")
    sha = r.get("commit_sha", "")
    if not sha:
        raise InputError(f"{r['_src']}: commit_sha missing for {k}")
    if sha != man[k]["commit_sha"]:
        raise InputError(f"{r['_src']}: commit {sha} does not match manifest {man[k]['commit_sha']} for {k}")
    return k


def collect_votes(rows, man, assessors):
    """-> votes[k][assessor] = label, adjud[k] = (label, reason), pending[k] = set of assessors with blank forms."""
    votes, adjud, pending = defaultdict(dict), {}, defaultdict(set)
    for r in rows:
        k = _check_id(r, man)
        who, lab = r.get("assessor", ""), r.get("label", "").upper()
        if who not in assessors and who != ADJ:
            raise InputError(f"{r['_src']}: unknown assessor {who!r}")
        if not lab:
            if who == ADJ:
                raise InputError(f"{r['_src']}: blank ADJUDICATED record for {k}")
            if who in votes[k] or who in pending[k]:
                raise InputError(f"{r['_src']}: duplicate record from {who} for {k}")
            pending[k].add(who)
            continue
        if lab not in LABELS:
            raise InputError(f"{r['_src']}: invalid label {lab!r}")
        if who == ADJ:
            if k in adjud:
                raise InputError(f"{r['_src']}: duplicate ADJUDICATED record for {k}")
            if not r.get("reason"):
                raise InputError(f"{r['_src']}: ADJUDICATED record for {k} has no reason")
            adjud[k] = (lab, r["reason"])
        else:
            if who in votes[k] or who in pending[k]:
                raise InputError(f"{r['_src']}: duplicate record from {who} for {k}")
            votes[k][who] = lab
    return votes, adjud, pending


def resolve(man, votes, adjud, assessors):
    """Final label or status per eligible release; never fills a missing vote."""
    out = {}
    for k, m in man.items():
        if m.get("excluded", "no") == "yes":
            out[k] = {"status": "EXCLUDED", "label": None, "reason": m.get("exclusion_reason", "")}
            continue
        v = votes.get(k, {})
        miss = [a for a in assessors if a not in v]
        if miss:
            out[k] = {"status": "MISSING_VOTE", "label": None, "missing": miss}
            continue
        vals = {v[a] for a in assessors}
        if len(vals) == 1:
            lab = vals.pop()
            out[k] = {"status": "UNDETERMINED" if lab == "UNDETERMINED" else "CONSENSUS", "label": lab,
                      "adjudication_ignored": k in adjud}
        elif k in adjud:
            lab = adjud[k][0]
            out[k] = {"status": "UNDETERMINED" if lab == "UNDETERMINED" else "ADJUDICATED", "label": lab,
                      "reason": adjud[k][1]}
        else:
            out[k] = {"status": "UNRESOLVED_DISAGREEMENT", "label": None}
    stray = [k for k in adjud if k not in man]
    if stray:
        raise InputError(f"adjudication for unknown releases: {stray}")
    return out


def cohen_kappa(a, b):
    """Unweighted Cohen's kappa. Returns (kappa, note); kappa is None when undefined."""
    n = len(a)
    if n == 0:
        return None, "no matched pairs"
    cats = sorted(set(a) | set(b))
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(c) / n) * (b.count(c) / n) for c in cats)
    if abs(1 - pe) < 1e-12:
        return None, "undefined: expected agreement is 1 (both assessors used a single, identical category)"
    return round((po - pe) / (1 - pe), 4), None


def agreement(man, votes, assessors):
    a1, a2 = assessors
    pairs = [(votes[k][a1], votes[k][a2]) for k in sorted(man)
             if man[k].get("excluded", "no") == "no" and a1 in votes.get(k, {}) and a2 in votes.get(k, {})]
    xs, ys = [p[0] for p in pairs], [p[1] for p in pairs]
    kappa, note = cohen_kappa(xs, ys)
    return {"pairs": len(pairs),
            "raw_agreement": round(sum(x == y for x, y in pairs) / len(pairs), 4) if pairs else None,
            "cohen_kappa": kappa, "kappa_note": note,
            "undetermined_handling": "UNDETERMINED is a third category in both raw agreement and kappa"}


def prop(rows, pred):
    k, n = sum(1 for r in rows if pred(r)), len(rows)
    res = {"k": k, "n": n, "p": round(k / n, 4) if n else None,
           "wilson95": [round(x, 4) for x in wilson_ci(k, n)] if n else None}
    by = defaultdict(list)
    for r in rows:
        by[r["product_id"]].append(r)
    prods = sorted(by)
    res["clusters"] = len(prods)
    if len(prods) >= MIN_CLUSTERS:
        rng, vals = random.Random(SEED), []
        for _ in range(5000):
            s = [r for p in (rng.choice(prods) for _ in prods) for r in by[p]]
            vals.append(sum(1 for r in s if pred(r)) / len(s))
        vals.sort()
        res["product_bootstrap95"] = [round(vals[124], 4), round(vals[4874], 4)]
    else:
        res["product_bootstrap95"] = None
        res["bootstrap_note"] = f"not computed: {len(prods)} product(s) contribute, fewer than {MIN_CLUSTERS}"
    return res


def crosscheck_status(d):
    present = d.get("independent_sbom_present", "")
    if present not in ("True", "False"):
        raise InputError(f"{d['_src']}: independent_sbom_present must be True/False")
    if present == "False":
        return "independent_sbom_missing"
    n = d.get("n_independent", "")
    if n == "":
        return "no_declared_ecosystem"
    if not n.isdigit():
        raise InputError(f"{d['_src']}: n_independent must be a non-negative integer or blank")
    return "evaluable" if int(n) >= MIN_INDEPENDENT else "below_minimum_components"


def load_decisions(rows, man):
    dec = {}
    for r in rows:
        k = _check_id(r, man)
        if k in dec:
            raise InputError(f"{r['_src']}: duplicate decision for {k}")
        if man[k].get("excluded", "no") == "yes":
            raise InputError(f"{r['_src']}: decision for excluded release {k}")
        for g in ("G2", "G3"):
            if r.get(g) not in DECISIONS:
                raise InputError(f"{r['_src']}: invalid {g} decision {r.get(g)!r}")
        count = str(r.get("unfetched_packages", ""))
        if not (count.isascii() and count.isdecimal()):
            raise InputError(f"{r['_src']}: unfetched_packages must be a nonnegative integer")
        dec[k] = {**r, "unfetched_packages": int(count), "crosscheck": crosscheck_status(r)}
    return dec


def analyse(manifest_rows, label_rows, decision_rows=None, assessors=("A", "B"), final=False):
    man = load_manifest(manifest_rows)
    votes, adjud, pending = collect_votes(label_rows, man, assessors)
    lab = resolve(man, votes, adjud, assessors)
    dec = load_decisions(decision_rows, man) if decision_rows is not None else {}
    eligible = [k for k in man if lab[k]["status"] != "EXCLUDED"]
    no_decision = sorted(k for k in eligible if k not in dec) if decision_rows is not None else None
    count = lambda s: sorted(f"{p} {t}" for (p, t) in eligible if lab[(p, t)]["status"] == s)  # noqa: E731
    problems = {"missing_votes": count("MISSING_VOTE"), "unresolved_disagreements": count("UNRESOLVED_DISAGREEMENT"),
                "missing_decisions": None if no_decision is None else [f"{p} {t}" for p, t in no_decision]}
    if final:
        if decision_rows is None:
            raise InputError("--final needs --decisions")
        bad = {k: v for k, v in problems.items() if v}
        if bad:
            raise InputError(f"final analysis blocked by unresolved records: {json.dumps(bad)}")
    rows = [{"product_id": k[0], "tag": k[1], "label": lab[k]["label"], **dec[k]} for k in eligible
            if k in dec and lab[k]["label"] in ("COMPLETE", "INCOMPLETE")]
    # The protocol excludes fetch gaps only from the two labelled endpoints.
    unfetched = sorted(f"{k[0]} {k[1]}" for k in eligible if k in dec and dec[k]["unfetched_packages"])
    rows = [r for r in rows if not r["unfetched_packages"]]
    inc = [r for r in rows if r["label"] == "INCOMPLETE"]
    comp_pass = [r for r in rows if r["label"] == "COMPLETE" and r["G2"] == "PASS"]
    all_dec = [{"product_id": k[0], **dec[k]} for k in eligible if k in dec]
    return {
        "status": "E9-H FINAL" if final else "E9-H DRAFT DIAGNOSTIC - not a result, do not report",
        "releases_in_manifest": len(man),
        "excluded": [{"release": f"{p} {t}", "reason": lab[(p, t)]["reason"]} for (p, t) in man if lab[(p, t)]["status"] == "EXCLUDED"],
        "label_status": {s: len(count(s)) for s in ("CONSENSUS", "ADJUDICATED", "UNDETERMINED", "MISSING_VOTE", "UNRESOLVED_DISAGREEMENT")},
        "pending_forms": {a: sum(a in pending.get(k, set()) for k in eligible) for a in assessors},
        "problems": problems,
        "agreement_before_adjudication": agreement(man, votes, assessors),
        "final_labels": {l: sum(1 for k in eligible if lab[k]["label"] == l) for l in LABELS},
        "unfetched_data": {"count": len(unfetched), "releases": unfetched},
        "endpoint1_false_pass_incomplete": {g: prop(inc, lambda r, g=g: r[g] == "PASS") for g in ("G2", "G3")},
        "endpoint2_additional_review_complete": prop(comp_pass, lambda r: r["G3"] == "REVIEW_REQUIRED"),
        "endpoint2_fail_complete": prop(comp_pass, lambda r: r["G3"] == "FAIL"),
        "endpoint3_review_rate": {g: prop(all_dec, lambda r, g=g: r[g] == "REVIEW_REQUIRED") for g in ("G2", "G3")},
        "endpoint4_crosscheck": {s: sum(1 for r in all_dec if r["crosscheck"] == s)
                                 for s in ("evaluable", "independent_sbom_missing", "below_minimum_components", "no_declared_ecosystem")},
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--labels", required=True, nargs="+")
    ap.add_argument("--decisions")
    ap.add_argument("--assessors", default="A,B")
    ap.add_argument("--final", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    assessors = tuple(a.assessors.split(","))
    if len(assessors) != 2 or ADJ in assessors:
        raise SystemExit("--assessors needs exactly two independent assessor ids")
    try:
        res = analyse(_rd([a.manifest]), _rd(a.labels), _rd([a.decisions]) if a.decisions else None, assessors, a.final)
    except InputError as e:
        raise SystemExit(f"E9-H input error: {e}")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / ("E9H.json" if a.final else "E9H-DRAFT.json")).write_text(json.dumps(res, indent=2) + "\n")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
