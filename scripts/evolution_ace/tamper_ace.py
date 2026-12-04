#!/usr/bin/env python3
"""Tamper suite: every mutation must make the standalone verifier fail."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = Path(os.environ.get("CAIN_ACE_ART", str(ROOT / "artifacts/ace")))
B = A / "bundle"
V = B / os.environ.get("CAIN_ACE_VERIFIER", "verify_ace_offline.py")


def run_verify(d):
    r = subprocess.run([sys.executable, str(d / "verify_ace_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode


def mutate(name, fn):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        fn(d)
        code = run_verify(d)
        return name, code != 0


def main():
    results = []

    def rep(d):
        p = d / "ACE_RUN_REPORT.json"
        x = json.loads(p.read_text())
        arm = "ADAPT2" if "ADAPT2" in x["arms"] else "ADAPT"
        x["by_salt"][x["salts"][0]]["arms"][arm]["final"] += 0.2
        p.write_text(json.dumps(x))

    def hyp(d):
        p = d / "ACE_RUN_REPORT.json"
        x = json.loads(p.read_text())
        k = list(x["hypotheses"])[0]
        x["hypotheses"][k]["verdict"] = "SUPPORTED" if x["hypotheses"][k]["verdict"] != "SUPPORTED" else "NOT_SUPPORTED"
        p.write_text(json.dumps(x))

    def rows(d):
        p = d / "ACE_ROWS.json"
        x = json.loads(p.read_text())
        x["rows"][0]["sealed"] = 1.0 if x["rows"][0]["sealed"] < 0.5 else 0.0
        p.write_text(json.dumps(x))

    def merkle(d):
        (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n")

    def sig(d):
        p = d / "MANIFEST.json"
        x = json.loads(p.read_text())
        x["signature"] = "00" * 64
        p.write_text(json.dumps(x))

    def drop(d):
        (d / "ACE_ROWS.json").unlink()

    def gov(d):
        p = d / "ACE_RUN_REPORT.json"
        x = json.loads(p.read_text())
        x["governance"]["jit_replay"]["ok"] = True
        p.write_text(json.dumps(x))

    for name, fn in (("report value", rep), ("hypothesis flip", hyp), ("row value", rows),
                     ("merkle root", merkle), ("manifest signature", sig), ("missing file", drop),
                     ("governance claim", gov)):
        results.append(mutate(name, fn))
    rejected = sum(1 for _, r in results if r)
    out = {"count": len(results), "rejected": rejected,
           "cases": [{"mutation": n, "rejected": r} for n, r in results]}
    (A / "ACE_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if rejected == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
