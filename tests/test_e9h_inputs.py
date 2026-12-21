"""Static checks on the E9-H held-out inputs (no labels, no gate decisions)."""
import csv
import hashlib
import importlib.util
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
E9 = ROOT / "experiments/e9_release_replay"
H = E9 / "e9h_heldout"


def rows(p):
    return list(csv.DictReader(open(p, newline="")))


def test_heldout_sample_is_disjoint_and_in_window():
    held, e9 = rows(H / "heldout_releases.csv"), rows(E9 / "releases.csv")
    assert len(held) == 47 and all(r["excluded"] == "no" for r in held)
    assert len({(r["product_id"], r["tag"]) for r in held}) == 47
    assert len({r["commit_sha"] for r in held}) == 47
    assert not {r["commit_sha"] for r in held} & {r["commit_sha"] for r in e9}
    assert {r["product_id"] for r in held} <= {r["product_id"] for r in e9}
    for r in held:
        assert date(2026, 10, 1) <= datetime.fromisoformat(r["release_date_utc"]).date() <= date(2026, 12, 15)


def test_heldout_inventory_summary_matches_manifest():
    held = {(r["product_id"], r["tag"]) for r in rows(H / "heldout_releases.csv")}
    summ = rows(H / "inventories/summary.csv")
    assert {(r["product_id"], r["tag"]) for r in summ} == held
    status = [r["inventory_status"] for r in summ]
    assert sum(s.startswith("resolve-in-ci") for s in status) == 10
    assert sum(s.startswith("no-package-manifest") for s in status) == 4
    for r in summ:
        f = H / "inventories" / r["product_id"] / f"{r['tag']}.csv"
        n = len(rows(f)) if f.exists() else 0
        assert (n > 0) == (r["inventory_status"] == "lockfile"), f  # non-lockfile files are header-only until CI resolves them


def test_protocol_snapshot_hash_matches():
    line = (H / "PROTOCOL.sha256").read_text().split()
    assert line[1] == "PROTOCOL.md"
    assert hashlib.sha256((H / "PROTOCOL.md").read_bytes()).hexdigest() == line[0]


def test_resolver_keeps_e9_inventories_separate(tmp_path):
    spec = importlib.util.spec_from_file_location("resolve_ci", ROOT / "tools/replay/resolve_ci.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    before = (E9 / "inventories/summary.csv").read_bytes()
    inv = tmp_path / "inv"
    inv.mkdir()
    (inv / "summary.csv").write_bytes((H / "inventories/summary.csv").read_bytes())
    # zigbee2mqtt has only committed lockfiles: nothing to resolve, nothing written
    m.main(["--e9", str(E9), "--product", "zigbee2mqtt", "--releases", str(H / "heldout_releases.csv"),
            "--inventories", str(inv)])
    assert not list(inv.glob("summary_ci_*")) and (E9 / "inventories/summary.csv").read_bytes() == before
