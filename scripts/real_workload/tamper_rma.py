#!/usr/bin/env python3
"""Tamper fixtures for RMA: each must be rejected."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
A = Path(__file__).resolve().parents[2] / "artifacts/real-memory/bundle"


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_rma_offline.py"), str(d)],
                       capture_output=True, text=True, timeout=900)
    return r.returncode != 0, r.returncode


def main():
    cases = []
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)/"b"; shutil.copytree(A, d)
        r = json.loads((d/"RMA_ROWS.json").read_text()); r["SHARED"][0]["ok"] = False
        (d/"RMA_ROWS.json").write_text(json.dumps(r, indent=1)); cases.append(("arm_flag", run(d)))
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)/"b"; shutil.copytree(A, d)
        r = json.loads((d/"RMA_RUN.json").read_text()); r["summary"]["ISOLATED"]["solved"] = 48
        (d/"RMA_RUN.json").write_text(json.dumps(r, indent=1)); cases.append(("summary", run(d)))
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)/"b"; shutil.copytree(A, d)
        m = json.loads((d/"RMA_MEMORY.json").read_text()); m["entries"][0]["value"]["shard"] = 2
        (d/"RMA_MEMORY.json").write_text(json.dumps(m, indent=1)); cases.append(("memory_value", run(d)))
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)/"b"; shutil.copytree(A, d)
        r = json.loads((d/"RMA_ROWS.json").read_text()); r["queries"][0][1] = 999
        (d/"RMA_ROWS.json").write_text(json.dumps(r, indent=1)); cases.append(("query_truth", run(d)))
    out = {"cases": [{"case": n, "rejected": ok, "exit": c} for n, (ok, c) in cases]}
    out["count"] = len(cases); out["rejected"] = sum(1 for c in out["cases"] if c["rejected"])
    (A/"RMA_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
