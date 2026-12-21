"""E9-H: build blinded labelling packets for two assessors, plus a separate coordinator folder.

    python tools/replay/e9h_packets.py --mirrors <bare mirrors> --out <dir>
        [--inventories experiments/e9_release_replay/e9h_heldout/inventories]

Writes
  <out>/assessor_A/, <out>/assessor_B/   one per assessor, to be sent separately:
      INSTRUCTIONS.md, labels_<X>.csv (rows in an assessor-specific seeded order), inventory/<product>__<tag>.csv
      for every release whose inventory exists, build_files/<product>__<tag>.txt, SHA256SUMS, and
      DRAFT-NOT-FOR-LABELLING.txt while any inventory is still pending.
  <out>/coordinator/                     never sent to assessors:
      items_key.csv, pending_and_excluded.csv, packet_hashes.csv
No gate decision, completeness-rule output, independent SBOM (Syft/Trivy) or other assessor's vote is included;
the script checks this and checks every file the sheets link to.
"""
import argparse
import csv
import hashlib
import random
import re
import shutil
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
E9H = ROOT / "experiments" / "e9_release_replay" / "e9h_heldout"
BUILD = re.compile(r"(^|/)(package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|go\.mod|go\.sum|Cargo\.toml|Cargo\.lock|"
                   r"requirements[^/]*\.txt|constraints[^/]*\.txt|pyproject\.toml|setup\.py|setup\.cfg|poetry\.lock|uv\.lock|"
                   r"pom\.xml|build\.gradle(\.kts)?|rebar\.config|rebar\.lock|mix\.exs|mix\.lock|platformio\.ini|"
                   r"CMakeLists\.txt|Makefile|meson\.build|conanfile\.(txt|py)|vcpkg\.json|\.gitmodules|Dockerfile[^/]*)$")
SEEDS = {"A": 2027, "B": 2028}
FORBIDDEN = re.compile(r"((^|[_.-])(g2|g3|gates?|decisions?|crosscheck|coverage|syft|trivy|opencra|labels_[ab])([_.-]|$)|\.cdx\.json$)", re.I)
SHEET = ["item_id", "product_id", "repo", "role", "declared_ecosystem", "tag", "commit_sha", "release_date_utc", "source_url",
         "inventory_method", "inventory_status", "inventory_file", "inventory_sha256", "build_files",
         "assessor", "label", "confidence", "missing_or_extra_components", "evidence_consulted", "notes"]


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build_files(mirror: Path, commit: str):
    r = subprocess.run(["git", "-C", str(mirror), "ls-tree", "-r", "--name-only", commit],
                       capture_output=True, text=True, timeout=1800)
    if r.returncode:
        raise SystemExit(f"cannot list {mirror} at {commit}: {r.stderr.strip()[:200]}")
    allf = r.stdout.splitlines()
    files = [f for f in allf if BUILD.search(f)]
    vend = sorted({f.split("vendor/")[0] + "vendor/" for f in allf if f.startswith("vendor/") or "/vendor/" in f})
    return files + [f"<vendored directory> {v}" for v in vend[:50]]


def inventory_state(inv_dir: Path, pid: str, tag: str, summ_status: str):
    """-> (status text, path or None). A header-only file is not an inventory."""
    f = inv_dir / pid / f"{tag}.csv"
    n = sum(1 for _ in csv.DictReader(open(f))) if f.exists() else 0
    if n:
        src = "resolved in CI" if not summ_status == "lockfile" else "committed lockfile"
        return f"AVAILABLE: {n} components ({src})", f
    if summ_status.startswith("resolve-in-ci"):
        return "PENDING: resolved in CI (workflow e9h-resolve) before labelling", None
    if summ_status.startswith("no-package-manifest"):
        return "NO_MANIFEST: no package manifest; E9 Syft fallback pending in CI (may stay empty)", None
    return f"EMPTY: {summ_status}", None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mirrors", required=True)
    ap.add_argument("--inventories", default=str(E9H / "inventories"))
    ap.add_argument("--releases", default=str(E9H / "heldout_releases.csv"))
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    prods = {p["id"]: p for p in yaml.safe_load(open(ROOT / "experiments/e9_release_replay/products.yaml"))["products"]}
    inv_dir = Path(a.inventories)
    summ = {(r["product_id"], r["tag"]): r for r in csv.DictReader(open(inv_dir / "summary.csv"))}
    rels = list(csv.DictReader(open(a.releases)))
    out = Path(a.out)
    if out.exists():
        shutil.rmtree(out)
    shared = out / "_shared"
    for d in ("inventory", "build_files"):
        (shared / d).mkdir(parents=True)
    items, pend = [], []
    for i, r in enumerate(rels, 1):
        pid, tag, commit = r["product_id"], r["tag"], r["commit_sha"]
        if r["excluded"] == "yes":
            pend.append({"product_id": pid, "tag": tag, "commit_sha": commit, "state": "EXCLUDED", "detail": r["exclusion_reason"]})
            continue
        key = f"{pid}__{tag}"
        state, f = inventory_state(inv_dir, pid, tag, summ[(pid, tag)]["inventory_status"])
        if f:
            shutil.copy(f, shared / "inventory" / f"{key}.csv")
        else:
            pend.append({"product_id": pid, "tag": tag, "commit_sha": commit, "state": state.split(":")[0], "detail": state})
        mirror = Path(a.mirrors) / (prods[pid]["repo"].replace("/", "_") + ".git")
        (shared / "build_files" / f"{key}.txt").write_text("\n".join(build_files(mirror, commit)) + "\n")
        items.append({"item_id": f"H{i:03d}", "product_id": pid, "repo": prods[pid]["repo"], "role": prods[pid]["role"],
                      "declared_ecosystem": prods[pid]["ecosystem"], "tag": tag, "commit_sha": commit,
                      "release_date_utc": r["release_date_utc"], "source_url": f"https://github.com/{prods[pid]['repo']}/tree/{commit}",
                      "inventory_method": prods[pid]["inventory_mode"], "inventory_status": state,
                      "inventory_file": f"inventory/{key}.csv" if f else "",
                      "inventory_sha256": sha(shared / "inventory" / f"{key}.csv") if f else "",
                      "build_files": f"build_files/{key}.txt"})
    draft = any(p["state"] in ("PENDING", "NO_MANIFEST") for p in pend)
    hashes = []
    for who, seed in SEEDS.items():
        d = out / f"assessor_{who}"
        shutil.copytree(shared, d)
        order = items[:]
        random.Random(seed).shuffle(order)
        with open(d / f"labels_{who}.csv", "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=SHEET, lineterminator="\n")
            w.writeheader()
            for it in order:
                w.writerow({**it, "assessor": who})
        shutil.copy(E9H / "ASSESSOR-INSTRUCTIONS.md", d / "INSTRUCTIONS.md")
        if draft:
            (d / "DRAFT-NOT-FOR-LABELLING.txt").write_text(
                "DRAFT. Some inventories are still pending CI resolution (see inventory_status in the sheet).\n"
                "Do not start labelling until the coordinator sends the final packet.\n")
        # checks: every linked file exists; nothing outcome-related is included
        for it in order:
            for col in ("inventory_file", "build_files"):
                if it[col] and not (d / it[col]).is_file():
                    raise SystemExit(f"packet {who}: missing linked file {it[col]}")
            if it["inventory_file"] and sha(d / it["inventory_file"]) != it["inventory_sha256"]:
                raise SystemExit(f"packet {who}: hash mismatch {it['inventory_file']}")
        for p in d.rglob("*"):
            rel = p.relative_to(d).as_posix()
            if p.is_file() and rel != f"labels_{who}.csv" and FORBIDDEN.search(p.name):
                raise SystemExit(f"packet {who}: forbidden file {rel}")
        sums = sorted((p.relative_to(d).as_posix(), sha(p)) for p in d.rglob("*") if p.is_file())
        (d / "SHA256SUMS").write_text("".join(f"{h}  {n}\n" for n, h in sums))
        hashes += [{"assessor": who, "file": n, "sha256": h} for n, h in sums if n.startswith("inventory/")]
    a_inv = {h["file"]: h["sha256"] for h in hashes if h["assessor"] == "A"}
    b_inv = {h["file"]: h["sha256"] for h in hashes if h["assessor"] == "B"}
    if a_inv != b_inv:
        raise SystemExit("inventory files differ between packets A and B")
    shutil.rmtree(shared)
    c = out / "coordinator"
    c.mkdir()
    for name, rows in (("items_key.csv", items), ("pending_and_excluded.csv", pend), ("packet_hashes.csv", hashes)):
        with open(c / name, "w", newline="") as fh:
            cols = list(rows[0]) if rows else ["product_id", "tag", "commit_sha", "state", "detail"]
            w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
    print(f"{len(items)} items, {len(pend)} pending or excluded; packets {'DRAFT' if draft else 'FINAL'} in {out}")


if __name__ == "__main__":
    main()
