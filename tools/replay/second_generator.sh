#!/usr/bin/env bash
# Second independent SBOM generator for the E9-G cross-check (post hoc, exploratory).
#
#   bash tools/replay/second_generator.sh [RELEASES_CSV] [OUT_DIR] [WORK_DIR]
#     RELEASES_CSV  manifest with header columns product_id, repo, tag, commit_sha
#                   (default: experiments/e9_release_replay/releases.csv; E9-H: e9h_heldout/heldout_releases.csv,
#                   rows with excluded=yes are skipped). Use a separate OUT_DIR per manifest.
#     OUT_DIR       one CycloneDX SBOM per release: <product>-<tag>.cdx.json (default /tmp/e9-trivy-sboms)
#     WORK_DIR      cached checkouts (default /tmp/e9-checkouts)
#
# For each release: verify (or create) an isolated checkout whose HEAD is exactly commit_sha and whose tree is clean;
# a cached checkout that is dirty or at another commit is discarded and fetched again. Generate the SBOM with Trivy
# into a temporary file and move it into place only on success, so a failed run never leaves a stale SBOM.
# The installed Trivy version must equal TRIVY_VERSION (0.69.3, the version used for the archived comparison);
# the script stops before scanning on a mismatch. --offline-scan: no remote Maven/registry lookups (Syft in E9 also
# read manifests without remote resolution).
# Log: OUT_DIR/run-log.tsv with expected and observed SHA, status, seconds and SHA-256 of each SBOM.
# Then:
#   python tools/replay/e9g_sensitivity.py --independent OUT_DIR --format cyclonedx --skip-repro-check --out <dir>
#   python tools/replay/e9g_generator_compare.py --syft <syft dir> --second OUT_DIR --label trivy-<version> --out <dir>
# Requirements: git, bash, python3, sha256sum, trivy == $TRIVY_VERSION on PATH, network access to $GIT_BASE.
set -u
TRIVY_VERSION="${TRIVY_VERSION:-0.69.3}"
GIT_BASE="${GIT_BASE:-https://github.com}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
REL="${1:-$ROOT/experiments/e9_release_replay/releases.csv}"
OUT="${2:-/tmp/e9-trivy-sboms}"; WORK="${3:-/tmp/e9-checkouts}"

observed="$(trivy --version 2>/dev/null | sed -n 's/^Version: *//p' | head -1)"
if [ "$observed" != "$TRIVY_VERSION" ]; then
  echo "trivy version mismatch: expected $TRIVY_VERSION, found '${observed:-none}'; nothing scanned" >&2
  exit 2
fi
[ -f "$REL" ] || { echo "manifest not found: $REL" >&2; exit 2; }
mkdir -p "$OUT" "$WORK"; LOG="$OUT/run-log.tsv"
echo "$observed" > "$OUT/trivy-version.txt"
printf 'product_id\ttag\texpected_sha\tobserved_sha\tcheckout\tstatus\tseconds\tsbom_sha256\n' > "$LOG"

python3 - "$REL" <<'PY' > "$OUT/.releases.tsv" || { echo "cannot read manifest $REL" >&2; exit 2; }
import csv, sys
rows = list(csv.DictReader(open(sys.argv[1], newline="")))
need = {"product_id", "repo", "tag", "commit_sha"}
if not rows or not need <= set(rows[0]):
    sys.exit(f"manifest needs columns {sorted(need)}")
for r in rows:
    if r.get("excluded", "no") == "yes":
        continue
    print("\t".join(r[k] for k in ("product_id", "repo", "tag", "commit_sha")))
PY

checkout() {  # $1 dir, $2 repo, $3 sha -> echoes reused|fetched|fetch_failed
  local d="$1" repo="$2" sha="$3" head
  if [ -d "$d/.git" ]; then
    head="$(git -C "$d" rev-parse --verify -q HEAD 2>/dev/null)"
    if [ "$head" = "$sha" ] && [ -z "$(git -C "$d" status --porcelain 2>/dev/null)" ]; then
      echo reused; return
    fi
  fi
  rm -rf "$d"
  if git init -q "$d" && git -C "$d" fetch -q --depth 1 "$GIT_BASE/$repo" "$sha" && git -C "$d" checkout -q --detach FETCH_HEAD; then
    echo fetched
  else
    echo fetch_failed
  fi
}

while IFS=$'\t' read -r pid repo tag sha; do
  t0=$(date +%s); d="$WORK/$pid-$tag"; dest="$OUT/$pid-$tag.cdx.json"; sum=""
  rm -f "$dest"                                   # never keep an SBOM from an earlier run
  co="$(checkout "$d" "$repo" "$sha")"
  obs="$(git -C "$d" rev-parse --verify -q HEAD 2>/dev/null)"; obs="${obs:-none}"
  if [ "$co" = fetch_failed ]; then
    status=fetch_failed
  elif [ "$obs" != "$sha" ]; then
    status=commit_mismatch
  else
    tmp="$(mktemp "$OUT/.tmp.XXXXXX")"
    if trivy fs --quiet --offline-scan --skip-version-check --format cyclonedx --output "$tmp" "$d"; then
      if [ -s "$tmp" ]; then mv "$tmp" "$dest"; status=ok; sum="$(sha256sum "$dest" | cut -d' ' -f1)"
      else status=no_output; fi
    else
      status=trivy_failed
    fi
    rm -f "$tmp"
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$pid" "$tag" "$sha" "$obs" "$co" "$status" "$(( $(date +%s) - t0 ))" "$sum" >> "$LOG"
done < "$OUT/.releases.tsv"
rm -f "$OUT/.releases.tsv"
total=$(( $(wc -l < "$LOG") - 1 )); ok=$(awk -F'\t' 'NR>1 && $6=="ok"' "$LOG" | wc -l)
echo "done: $ok ok of $total releases; see $LOG"
[ "$ok" -eq "$total" ]
