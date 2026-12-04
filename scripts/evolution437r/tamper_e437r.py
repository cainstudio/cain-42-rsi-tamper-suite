#!/usr/bin/env python3
"""E437-R post-seal tamper suite: semantic mutations must be rejected."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e437r/bundle"
A = ROOT / "artifacts/e437r"


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e437r_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1][:160]


def mutate(fn):
    tmp = Path(tempfile.mkdtemp(prefix="e437r-tamper-"))
    d = tmp / "bundle"
    shutil.copytree(B, d)
    fn(d)
    return d


def jset(path, key, value):
    o = json.loads(path.read_text())
    o[key] = value
    path.write_text(json.dumps(o, indent=1))


def main():
    cases = []

    def v(d):
        jset(d / "E437R_RUN_REPORT.json", "verdict", "NOT_SUPPORTED")

    def hl(d):
        p = d / "E437R_RUN_REPORT.json"
        o = json.loads(p.read_text()); o["headline"]["rebuild_affected"] = 0.0
        p.write_text(json.dumps(o, indent=1))

    def hyp(d):
        p = d / "E437R_RUN_REPORT.json"
        o = json.loads(p.read_text()); o["hypotheses"]["H4_rebuild_restores"]["verdict"] = "NOT_SUPPORTED"
        p.write_text(json.dumps(o, indent=1))

    def summary(d):
        p = d / "E437R_RUN_REPORT.json"
        o = json.loads(p.read_text()); o["summary"]["primary"]["affected"]["REBUILD"]["solved_rate"] = 0.0
        p.write_text(json.dumps(o, indent=1))

    def salts(d):
        p = d / "SALTS.json"
        o = json.loads(p.read_text()); o["primary"] = "00" * 32
        p.write_text(json.dumps(o, indent=1))

    def delete_verifier(d):
        (d / "verify_e437r_offline.py").unlink()

    def manifest(d):
        p = d / "E437R_MANIFEST.json"
        o = json.loads(p.read_text()); o["headline"]["verdict"] = "SUPPORTED"
        p.write_text(json.dumps(o, indent=1))

    for name, fn in [("verdict", v), ("headline", hl), ("hypothesis", hyp), ("summary", summary),
                     ("salts", salts), ("manifest", manifest), ("delete_verifier", delete_verifier)]:
        d = mutate(fn)
        rc, last = run(d)
        cases.append({"case": name, "returncode": rc, "rejected": rc != 0, "last": last})
        shutil.rmtree(d.parent, ignore_errors=True)

    out = {"schema": "cain42.e437r.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "E437R_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    if out["rejected"] != out["count"]:
        raise SystemExit("tamper suite failed")


if __name__ == "__main__":
    main()
