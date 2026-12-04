#!/usr/bin/env python3
"""E163 tamper fixtures: every protected-file change must make the offline verifier fail."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/evolution163/bundle"
A = ROOT / "artifacts/evolution163"


def run_verify(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e163_offline.py"), str(d)], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout + r.stderr).strip() else ""


def fixture(name, mutate):
    td = Path(tempfile.mkdtemp(prefix="e163tamper"))
    d = td / "bundle"
    shutil.copytree(B, d)
    mutate(d)
    rc, last = run_verify(d)
    shutil.rmtree(td, ignore_errors=True)
    return {"fixture": name, "rejected": rc != 0, "returncode": rc, "last": last}


def main():
    def txt(p, s):
        (d := p).write_text(s)

    def mutate_status(d):
        s = json.loads((d / "E163_EXPERIMENT_SUMMARY.json").read_text()); s["status"] = "AGI: ACHIEVED"; (d / "E163_EXPERIMENT_SUMMARY.json").write_text(json.dumps(s))

    def mutate_score(d):
        p = d / "raw/sealed_scores.jsonl"; lines = p.read_text().splitlines(); r = json.loads(lines[0]); r["quality"] = 1.0
        lines[0] = json.dumps(r); p.write_text("\n".join(lines) + "\n")

    def mutate_prereg(d):
        with (d / "E163_PREREGISTRATION.json").open("a") as f:
            f.write("\n")

    def mutate_sig(d):
        m = json.loads((d / "E163_MANIFEST.json").read_text()); m["signature"] = ("0" * 8) + m["signature"][8:]
        (d / "E163_MANIFEST.json").write_text(json.dumps(m))

    def mutate_hash(d):
        m = json.loads((d / "E163_MANIFEST.json").read_text()); k = sorted(m["files"])[0]
        m["files"][k] = "0" * 64
        (d / "E163_MANIFEST.json").write_text(json.dumps(m))

    def delete_file(d):
        k = sorted(json.loads((d / "E163_MANIFEST.json").read_text())["files"])[0]
        (d / k).unlink()

    def add_file(d):
        (d / "injected.txt").write_text("not in the manifest")

    def flip_verdict(d):
        h = json.loads((d / "E163_HYPOTHESIS_RESULTS.json").read_text()); h["verdicts"]["H3"] = "SUPPORTED"
        (d / "E163_HYPOTHESIS_RESULTS.json").write_text(json.dumps(h))

    fixtures = [("status overclaim", mutate_status), ("sealed score changed", mutate_score),
                ("preregistration changed", mutate_prereg), ("manifest signature altered", mutate_sig),
                ("manifest file hash altered", mutate_hash), ("manifested file deleted", delete_file),
                ("unlisted file injected", add_file), ("H3 verdict flipped", flip_verdict)]
    res = [fixture(n, f) for n, f in fixtures]
    out = {"schema": "cain42.e163.tamper.v1", "fixtures": res, "all_rejected": all(r["rejected"] for r in res),
           "count": len(res)}
    (A / "E163_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"all_rejected": out["all_rejected"], "count": out["count"],
                      "detail": [(r["fixture"], r["rejected"]) for r in res]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
