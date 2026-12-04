#!/usr/bin/env python3
"""Tamper fixtures for RSP: each must be rejected by the standalone auditor."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

A = Path(__file__).resolve().parents[2] / "artifacts/real-precision/bundle"


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_rsp_offline.py"), str(d)],
                       capture_output=True, text=True, timeout=900)
    return r.returncode != 0, r.returncode, (r.stdout or r.stderr)[-160:]


def main():
    cases = []
    # 1. a row's v3 detection removed
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(A, d)
        rows = json.loads((d / "RSP_ROWS.json").read_text())
        pos = next(r for r in rows if r["label"] == 1)
        pos["detections"]["v3"] = 0
        (d / "RSP_ROWS.json").write_text(json.dumps(rows, indent=1))
        cases.append(("row_detection", run(d)))
    # 2. v1 precision flipped to 1.0
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(A, d)
        r = json.loads((d / "RSP_RUN.json").read_text())
        r["metrics"]["v1"]["precision"] = 1.0
        (d / "RSP_RUN.json").write_text(json.dumps(r, indent=1))
        cases.append(("metric_flip", run(d)))
    # 3. memory value changed (re-signed? no: plain edit must fail the chain)
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(A, d)
        m = json.loads((d / "RSP_MEMORY.json").read_text())
        es = m["entries"]
        es[0]["value"]["label"] = 0 if es[0]["value"]["label"] == 1 else 1
        (d / "RSP_MEMORY.json").write_text(json.dumps(m, indent=1))
        cases.append(("memory_value", run(d)))
    # 4. a boundary probe removed
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(A, d)
        r = json.loads((d / "RSP_RUN.json").read_text())
        r["boundary"]["probes"] = [p for p in r["boundary"]["probes"] if p["probe"] != "ssh_private_key"]
        (d / "RSP_RUN.json").write_text(json.dumps(r, indent=1))
        cases.append(("probe_removed", run(d)))
    out = {"cases": [{"case": n, "rejected": ok, "exit": c, "tail": s} for n, (ok, c, s) in cases]}
    out["count"] = len(cases); out["rejected"] = sum(1 for c in out["cases"] if c["rejected"])
    (A / "RSP_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "cases": [c["case"] for c in out["cases"] if c["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
