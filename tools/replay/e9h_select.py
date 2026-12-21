"""E9-H split T: select held-out releases of the 20 E9 products with a fixed rule (no outcome data used).

Rule (PROTOCOL.md §3, split T):
  * stable tags only (same pattern as E9, or the product's tag_pattern)
  * release date = committer date of the tagged commit (UTC)
  * window 2026-10-01 .. 2026-12-15 inclusive, calendar-month bins (Oct, Nov, Dec)
  * per product and month: the latest-dated stable tag -> at most 3 releases per product
  * excluded: any tag or commit already in the 144 E9 releases (releases.csv)

    python tools/replay/e9h_select.py --mirrors /path/to/bare-mirrors \
        --out experiments/e9_release_replay/e9h_heldout/heldout_releases.csv
Mirrors: `git clone --bare --filter=tree:0 <repo>` (commits and tags only).
"""
import argparse
import csv
import re
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from select_releases import STABLE, tags_with_dates

ROOT = Path(__file__).resolve().parents[2]
E9 = ROOT / "experiments" / "e9_release_replay"
START, END = date(2026, 10, 1), date(2026, 12, 15)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--mirrors", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    products = yaml.safe_load(open(E9 / "products.yaml"))["products"]
    e9 = list(csv.DictReader(open(E9 / "releases.csv")))
    seen_sha = {r["commit_sha"] for r in e9}
    seen_tag = {(r["product_id"], r["tag"]) for r in e9}
    rows = []
    for p in products:
        mirror = Path(a.mirrors) / (p["repo"].replace("/", "_") + ".git")
        pat = re.compile(p["tag_pattern"]) if p.get("tag_pattern") else STABLE
        best = {}
        for t, sha, dt in tags_with_dates(mirror, pat):
            d = dt.date()
            if not (START <= d <= END):
                continue
            m = (d.year, d.month)
            if m not in best or dt > best[m][2]:
                best[m] = (t, sha, dt)
        for m in sorted(best):
            t, sha, dt = best[m]
            excl = sha in seen_sha or (p["id"], t) in seen_tag
            rows.append({"product_id": p["id"], "repo": p["repo"], "ecosystem": p["ecosystem"], "tag": t,
                         "commit_sha": sha, "release_date_utc": dt.isoformat(), "split": "T",
                         "excluded": "yes" if excl else "no",
                         "exclusion_reason": "in E9 sample" if excl else ""})
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    n = sum(r["excluded"] == "no" for r in rows)
    print(f"selected {n} releases ({len(rows) - n} excluded) from {len({r['product_id'] for r in rows})} products")


if __name__ == "__main__":
    main()
