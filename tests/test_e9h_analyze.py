"""Regression tests for the E9-H held-out analysis (synthetic data only; no held-out labels exist)."""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("e9h_analyze", ROOT / "tools/replay/e9h_analyze.py")
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


def man(n, products=None):
    products = products or ["p"] * n
    return [{"product_id": products[i], "tag": f"t{i}", "commit_sha": f"c{i}", "excluded": "no",
             "exclusion_reason": "", "_src": "m"} for i in range(n)]


def vote(i, who, label, product="p", reason=""):
    return {"product_id": product, "tag": f"t{i}", "commit_sha": f"c{i}", "assessor": who, "label": label,
            "reason": reason, "_src": "l"}


def dec(i, g2, g3, product="p", present="True", n="50"):
    return {"product_id": product, "tag": f"t{i}", "commit_sha": f"c{i}", "G2": g2, "G3": g3,
            "unfetched_packages": "0", "independent_sbom_present": present, "n_independent": n, "_src": "d"}


# --- the two confirmed defects -------------------------------------------------------------------
def test_single_assessor_is_not_a_label():
    r = H.analyse(man(1), [vote(0, "A", "COMPLETE")])
    assert r["label_status"]["MISSING_VOTE"] == 1
    assert r["final_labels"]["COMPLETE"] == 0
    assert r["problems"]["missing_votes"] == ["p t0"]
    with pytest.raises(H.InputError, match="unresolved"):
        H.analyse(man(1), [vote(0, "A", "COMPLETE")], [dec(0, "PASS", "PASS")], final=True)


def test_constant_identical_labels_give_undefined_kappa():
    lab = [vote(i, w, "COMPLETE") for i in range(3) for w in "AB"]
    a = H.analyse(man(3), lab)["agreement_before_adjudication"]
    assert a["cohen_kappa"] is None and "undefined" in a["kappa_note"]
    assert a["raw_agreement"] == 1.0 and a["pairs"] == 3


# --- kappa ---------------------------------------------------------------------------------------
def test_kappa_perfect_nonconstant():
    assert H.cohen_kappa(["COMPLETE", "INCOMPLETE"], ["COMPLETE", "INCOMPLETE"]) == (1.0, None)


def test_kappa_zero():
    a = ["COMPLETE", "COMPLETE", "INCOMPLETE", "INCOMPLETE"]
    b = ["COMPLETE", "INCOMPLETE", "COMPLETE", "INCOMPLETE"]
    assert H.cohen_kappa(a, b) == (0.0, None)


def test_no_pairs_gives_null_rates():
    a = H.analyse(man(2), [])["agreement_before_adjudication"]
    assert a["pairs"] == 0 and a["raw_agreement"] is None and a["cohen_kappa"] is None


def test_agreement_excludes_excluded_releases():
    m = man(2)
    m[1]["excluded"] = "yes"
    m[1]["exclusion_reason"] = "inventory resolution failed"
    lab = [vote(0, "A", "COMPLETE"), vote(0, "B", "COMPLETE"), vote(1, "A", "COMPLETE"), vote(1, "B", "INCOMPLETE")]
    r = H.analyse(m, lab)
    assert r["agreement_before_adjudication"]["pairs"] == 1
    assert r["excluded"] == [{"release": "p t1", "reason": "inventory resolution failed"}]


# --- consensus, disagreement, adjudication --------------------------------------------------------
def test_two_undetermined_stay_undetermined():
    r = H.analyse(man(1), [vote(0, "A", "UNDETERMINED"), vote(0, "B", "UNDETERMINED")])
    assert r["label_status"]["UNDETERMINED"] == 1 and r["final_labels"]["UNDETERMINED"] == 1


def test_disagreement_needs_adjudication_with_reason():
    lab = [vote(0, "A", "COMPLETE"), vote(0, "B", "INCOMPLETE")]
    assert H.analyse(man(1), lab)["label_status"]["UNRESOLVED_DISAGREEMENT"] == 1
    with pytest.raises(H.InputError, match="no reason"):
        H.analyse(man(1), lab + [vote(0, "ADJUDICATED", "INCOMPLETE")])
    r = H.analyse(man(1), lab + [vote(0, "ADJUDICATED", "INCOMPLETE", reason="vendored deps missing")])
    assert r["label_status"]["ADJUDICATED"] == 1 and r["final_labels"]["INCOMPLETE"] == 1
    assert r["agreement_before_adjudication"]["raw_agreement"] == 0.0  # original votes preserved


def test_adjudication_cannot_replace_missing_vote():
    r = H.analyse(man(1), [vote(0, "A", "COMPLETE"), vote(0, "ADJUDICATED", "COMPLETE", reason="x")])
    assert r["label_status"]["MISSING_VOTE"] == 1 and r["final_labels"]["COMPLETE"] == 0


def test_blank_forms_are_pending():
    r = H.analyse(man(2), [vote(0, "A", ""), vote(0, "B", ""), vote(1, "A", "COMPLETE"), vote(1, "B", "")])
    assert r["pending_forms"] == {"A": 1, "B": 2}
    assert r["label_status"]["MISSING_VOTE"] == 2


# --- input validation ----------------------------------------------------------------------------
@pytest.mark.parametrize("rows,msg", [
    ([vote(0, "A", "COMPLETE"), vote(0, "A", "INCOMPLETE")], "duplicate"),
    ([vote(0, "A", "COMPLETE"), vote(0, "A", "")], "duplicate"),
    ([vote(0, "C", "COMPLETE")], "unknown assessor"),
    ([vote(0, "A", "MOSTLY")], "invalid label"),
    ([vote(5, "A", "COMPLETE")], "unexpected release"),
    ([{**vote(0, "A", "COMPLETE"), "commit_sha": "other"}], "does not match"),
    ([vote(0, "A", "COMPLETE"), vote(0, "B", "INCOMPLETE"), vote(0, "ADJUDICATED", "COMPLETE", reason="a"),
      vote(0, "ADJUDICATED", "INCOMPLETE", reason="b")], "duplicate ADJUDICATED"),
])
def test_invalid_labels_rejected(rows, msg):
    with pytest.raises(H.InputError, match=msg):
        H.analyse(man(1), rows)


@pytest.mark.parametrize("rows,msg", [
    ([dec(0, "PASS", "PASS"), dec(0, "PASS", "FAIL")], "duplicate decision"),
    ([dec(0, "PASSED", "PASS")], "invalid G2"),
    ([dec(0, "PASS", "PASS", present="maybe")], "independent_sbom_present"),
    ([dec(3, "PASS", "PASS")], "unexpected release"),
])
def test_invalid_decisions_rejected(rows, msg):
    lab = [vote(0, w, "COMPLETE") for w in "AB"]
    with pytest.raises(H.InputError, match=msg):
        H.analyse(man(1), lab, rows)


def test_decision_for_excluded_release_rejected():
    m = man(1)
    m[0]["excluded"] = "yes"
    with pytest.raises(H.InputError, match="excluded"):
        H.analyse(m, [], [dec(0, "PASS", "PASS")])


def test_final_rejects_missing_decisions():
    lab = [vote(i, w, "COMPLETE") for i in range(2) for w in "AB"]
    with pytest.raises(H.InputError, match="missing_decisions"):
        H.analyse(man(2), lab, [dec(0, "PASS", "PASS")], final=True)


# --- endpoints -----------------------------------------------------------------------------------
def test_endpoint2_counts_review_only_and_fail_separately():
    lab = [vote(i, w, "COMPLETE") for i in range(3) for w in "AB"]
    d = [dec(0, "PASS", "REVIEW_REQUIRED"), dec(1, "PASS", "FAIL"), dec(2, "REVIEW_REQUIRED", "REVIEW_REQUIRED")]
    r = H.analyse(man(3), lab, d, final=True)
    assert r["endpoint2_additional_review_complete"]["k"] == 1 and r["endpoint2_additional_review_complete"]["n"] == 2
    assert r["endpoint2_fail_complete"]["k"] == 1


def test_zero_denominator_is_null():
    lab = [vote(0, w, "COMPLETE") for w in "AB"]
    r = H.analyse(man(1), lab, [dec(0, "PASS", "PASS")], final=True)
    e1 = r["endpoint1_false_pass_incomplete"]["G2"]
    assert e1["n"] == 0 and e1["p"] is None and e1["wilson95"] is None


@pytest.mark.parametrize("k,expect", [(4, False), (5, True)])
def test_bootstrap_needs_five_products(k, expect):
    prods = [f"p{i}" for i in range(k)]
    m = man(k, prods)
    lab = [vote(i, w, "INCOMPLETE", product=prods[i]) for i in range(k) for w in "AB"]
    d = [dec(i, "PASS", "REVIEW_REQUIRED", product=prods[i]) for i in range(k)]
    e = H.analyse(m, lab, d, final=True)["endpoint1_false_pass_incomplete"]["G2"]
    assert (e["product_bootstrap95"] is not None) is expect
    assert e["clusters"] == k and e["wilson95"] is not None


def test_crosscheck_conditions_stay_identifiable():
    lab = [vote(i, w, "INCOMPLETE") for i in range(4) for w in "AB"]
    d = [dec(0, "PASS", "PASS", present="False", n=""), dec(1, "PASS", "PASS", n="3"),
         dec(2, "PASS", "PASS", n=""), dec(3, "PASS", "REVIEW_REQUIRED", n="40")]
    r = H.analyse(man(4), lab, d, final=True)
    assert r["endpoint4_crosscheck"] == {"evaluable": 1, "independent_sbom_missing": 1,
                                         "below_minimum_components": 1, "no_declared_ecosystem": 1}
    # labels, not cross-check conditions, decide completeness
    assert r["final_labels"]["INCOMPLETE"] == 4


def test_cli_draft_on_real_manifest_with_blank_packets(tmp_path):
    """The shipped manifest with blank forms gives a draft diagnostic, and --final is refused."""
    mf = ROOT / "experiments/e9_release_replay/e9h_heldout/heldout_releases.csv"
    import csv
    rows = list(csv.DictReader(open(mf)))
    for who in "AB":
        with open(tmp_path / f"{who}.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["product_id", "tag", "commit_sha", "assessor", "label"])
            w.writeheader()
            for r in rows:
                w.writerow({"product_id": r["product_id"], "tag": r["tag"], "commit_sha": r["commit_sha"],
                            "assessor": who, "label": ""})
    H.main(["--manifest", str(mf), "--labels", str(tmp_path / "A.csv"), str(tmp_path / "B.csv"), "--out", str(tmp_path / "o")])
    assert (tmp_path / "o/E9H-DRAFT.json").exists()
    with pytest.raises(SystemExit, match="input error"):
        H.main(["--manifest", str(mf), "--labels", str(tmp_path / "A.csv"), str(tmp_path / "B.csv"),
                "--decisions", str(tmp_path / "A.csv"), "--final", "--out", str(tmp_path / "o")])


def test_fetch_gaps_only_excluded_from_labelled_endpoints():
    labels = [vote(i, a, "INCOMPLETE" if i < 2 else "COMPLETE") for i in range(3) for a in "AB"]
    decisions = [dec(0, "PASS", "PASS"),
                 dict(dec(1, "REVIEW_REQUIRED", "REVIEW_REQUIRED"), unfetched_packages="1"),
                 dict(dec(2, "PASS", "REVIEW_REQUIRED"), unfetched_packages="2")]
    result = H.analyse(man(3), labels, decisions, final=True)
    for gate in ("G2", "G3"):
        assert result["endpoint1_false_pass_incomplete"][gate]["n"] == 1
        assert result["endpoint1_false_pass_incomplete"][gate]["k"] == 1
        assert result["endpoint3_review_rate"][gate]["n"] == 3
    assert result["endpoint2_additional_review_complete"]["n"] == 0
    assert result["endpoint4_crosscheck"]["evaluable"] == 3
    assert result["unfetched_data"] == {"count": 2, "releases": ["p t1", "p t2"]}


@pytest.mark.parametrize("value", [None, "", "-1", "1.5", "unknown"])
def test_fetch_count_required(value):
    d = dec(0, "PASS", "PASS")
    if value is None:
        del d["unfetched_packages"]
    else:
        d["unfetched_packages"] = value
    with pytest.raises(H.InputError, match="unfetched_packages"):
        H.analyse(man(1), [], [d])
