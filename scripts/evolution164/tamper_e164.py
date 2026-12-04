#!/usr/bin/env python3
"""E164 tamper fixtures: every protected-file change must make the offline verifier fail."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/evolution164/bundle"
A = ROOT / "artifacts/evolution164"


def run_verify(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e164_offline.py"), str(d)], capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1] if (r.stdout + r.stderr).strip() else ""


def fixture(name, mutate):
    td = Path(tempfile.mkdtemp(prefix="e164tamper"))
    d = td / "bundle"
    shutil.copytree(B, d)
    mutate(d)
    rc, last = run_verify(d)
    shutil.rmtree(td, ignore_errors=True)
    return {"fixture": name, "rejected": rc != 0, "returncode": rc, "last": last}


def main():
    def m_status(d):
        s = json.loads((d / "E164_EXPERIMENT_SUMMARY.json").read_text()); s["status"] = "AGI: ACHIEVED"; (d / "E164_EXPERIMENT_SUMMARY.json").write_text(json.dumps(s))
    def m_score(d):
        p = d / "raw/integration.jsonl"; lines = p.read_text().splitlines(); r = json.loads(lines[0]); r["score"] = 1.0
        lines[0] = json.dumps(r); p.write_text("\n".join(lines) + "\n")
    def m_pre(d):
        with (d / "E164_PREREGISTRATION.json").open("a") as f: f.write("\n")
    def m_sig(d):
        m = json.loads((d / "E164_MANIFEST.json").read_text()); m["signature"] = ("0" * 8) + m["signature"][8:]
        (d / "E164_MANIFEST.json").write_text(json.dumps(m))
    def m_hash(d):
        m = json.loads((d / "E164_MANIFEST.json").read_text()); k = sorted(m["files"])[0]; m["files"][k] = "0" * 64
        (d / "E164_MANIFEST.json").write_text(json.dumps(m))
    def m_del(d):
        k = sorted(json.loads((d / "E164_MANIFEST.json").read_text())["files"])[0]; (d / k).unlink()
    def m_add(d):
        (d / "injected.txt").write_text("not in the manifest")
    def m_verdict(d):
        h = json.loads((d / "E164_HYPOTHESIS_RESULTS.json").read_text()); h["verdicts"]["H1"] = "SUPPORTED"
        (d / "E164_HYPOTHESIS_RESULTS.json").write_text(json.dumps(h))
    fixtures = [("status overclaim", m_status), ("sealed score changed", m_score), ("preregistration changed", m_pre),
                ("manifest signature altered", m_sig), ("manifest file hash altered", m_hash),
                ("manifested file deleted", m_del), ("unlisted file injected", m_add), ("H1 verdict flipped", m_verdict)]
    res = [fixture(n, f) for n, f in fixtures]
    out = {"schema": "cain42.e164.tamper.v1", "fixtures": res, "all_rejected": all(r["rejected"] for r in res), "count": len(res)}
    (A / "E164_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"all_rejected": out["all_rejected"], "count": out["count"]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
