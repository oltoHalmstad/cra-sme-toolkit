"""Local-fixture tests for tools/replay/second_generator.sh (fake trivy, local git repositories; no network)."""
import csv
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/replay/second_generator.sh"
pytestmark = pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="needs git and bash")

FAKE_TRIVY = """#!/usr/bin/env bash
if [ "$1" = "--version" ]; then echo "Version: ${FAKE_VER:-0.69.3}"; exit 0; fi
out=""; while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done
case "${FAKE_MODE:-ok}" in
  ok) echo '{"bomFormat":"CycloneDX","components":[]}' > "$out";;
  fail) echo partial > "$out"; exit 1;;
  empty) : > "$out";;
esac
"""


def git(*a, cwd=None):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def env(tmp_path):
    base = tmp_path / "remote"
    repo = base / "org" / "proj"
    repo.mkdir(parents=True)
    git("init", "-q", cwd=repo)
    git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=repo)
    shas = []
    for i in range(2):
        (repo / "f.txt").write_text(str(i))
        git("add", ".", cwd=repo)
        git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", str(i), cwd=repo)
        shas.append(git("rev-parse", "HEAD", cwd=repo))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "trivy").write_text(FAKE_TRIVY)
    (bindir / "trivy").chmod(0o755)
    man = tmp_path / "releases.csv"
    with open(man, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["product_id", "repo", "ecosystem", "tag", "commit_sha", "excluded"])
        w.writerow(["proj", "org/proj", "npm", "v1", shas[1], "no"])
        w.writerow(["proj", "org/proj", "npm", "v0", shas[0], "yes"])
    e = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "GIT_BASE": f"file://{base}",
         "GIT_CONFIG_GLOBAL": "/dev/null"}
    return {"tmp": tmp_path, "shas": shas, "man": man, "env": e, "out": tmp_path / "out", "work": tmp_path / "work"}


def run(env, **extra):
    e = {**env["env"], **extra}
    return subprocess.run(["bash", str(SCRIPT), str(env["man"]), str(env["out"]), str(env["work"])],
                          env=e, capture_output=True, text=True)


def log(env):
    return list(csv.DictReader(open(env["out"] / "run-log.tsv"), delimiter="\t"))


def test_success_skips_excluded_and_logs_sha(env):
    r = run(env)
    assert r.returncode == 0, r.stderr
    rows = log(env)
    assert len(rows) == 1  # excluded row skipped
    assert rows[0]["status"] == "ok" and rows[0]["checkout"] == "fetched"
    assert rows[0]["observed_sha"] == rows[0]["expected_sha"] == env["shas"][1]
    assert rows[0]["sbom_sha256"] and (env["out"] / "proj-v1.cdx.json").exists()
    assert (env["out"] / "trivy-version.txt").read_text().strip() == "0.69.3"


def test_version_mismatch_stops_before_scanning(env):
    r = run(env, FAKE_VER="0.70.0")
    assert r.returncode == 2 and "version mismatch" in r.stderr
    assert not (env["out"] / "run-log.tsv").exists() and not (env["work"]).exists()


def test_successful_reuse_of_clean_checkout(env):
    assert run(env).returncode == 0
    assert run(env).returncode == 0
    assert log(env)[0]["checkout"] == "reused"


def test_wrong_cached_commit_is_replaced(env):
    d = env["work"] / "proj-v1"
    d.mkdir(parents=True)
    git("init", "-q", cwd=d)
    git("fetch", "-q", "--depth", "1", env["env"]["GIT_BASE"] + "/org/proj", env["shas"][0], cwd=d)
    git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=d)
    assert run(env).returncode == 0
    row = log(env)[0]
    assert row["checkout"] == "fetched" and row["observed_sha"] == env["shas"][1]


def test_dirty_cached_checkout_is_replaced(env):
    assert run(env).returncode == 0
    (env["work"] / "proj-v1" / "f.txt").write_text("edited")
    assert run(env).returncode == 0
    assert log(env)[0]["checkout"] == "fetched"
    assert (env["work"] / "proj-v1" / "f.txt").read_text() == "1"


def test_failed_scan_leaves_no_stale_sbom(env):
    assert run(env).returncode == 0
    assert (env["out"] / "proj-v1.cdx.json").exists()
    r = run(env, FAKE_MODE="fail")
    assert r.returncode != 0
    assert log(env)[0]["status"] == "trivy_failed"
    assert not (env["out"] / "proj-v1.cdx.json").exists()
    assert not list(env["out"].glob(".tmp.*"))


def test_missing_sbom_output_is_reported(env):
    r = run(env, FAKE_MODE="empty")
    assert r.returncode != 0
    assert log(env)[0]["status"] == "no_output" and not (env["out"] / "proj-v1.cdx.json").exists()


def test_fetch_failure_is_logged(env):
    r = run(env, GIT_BASE="file:///nonexistent")
    assert r.returncode != 0 and log(env)[0]["status"] == "fetch_failed"


def test_heldout_manifest_columns_are_accepted():
    hdr = next(csv.reader(open(ROOT / "experiments/e9_release_replay/e9h_heldout/heldout_releases.csv")))
    assert {"product_id", "repo", "tag", "commit_sha", "excluded"} <= set(hdr)
