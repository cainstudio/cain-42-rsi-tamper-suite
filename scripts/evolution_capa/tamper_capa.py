#!/usr/bin/env python3
"""Tamper suite for the CPA bundle.  Every mutation must make the standalone verifier fail.

The verifier re-executes the campaign, so the cases run concurrently (one subprocess each).
"""
import json, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/capa/bundle"
V = "verify_capa_offline.py"


def run(bundle):
    p = subprocess.run([sys.executable, str(bundle / V), str(bundle)], capture_output=True, text=True, timeout=7200)
    return p.returncode, p.stdout.strip().splitlines()[:2]


def mutate_json(path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


def main():
    if not (A / V).exists():
        raise SystemExit(f"bundle not built: {A}")
    base = Path(tempfile.mkdtemp(prefix="capa_tamper_"))
    ref = base / "ref"
    shutil.copytree(A, ref)
    rc, out = run(ref)
    if rc != 0:
        raise SystemExit(f"BASELINE_VERIFIER_FAILED {rc} {out}")

    def f_verdict(d):
        mutate_json(d / "CPA_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "AGI_RSI_ESTABLISHED"))

    def f_sealed(d):
        def m(o):
            o["measures"]["salt1"]["sealed"]["in_family"]["BRANCH"]["solved"] += 5
        mutate_json(d / "CPA_RUN_REPORT.json", m)

    def f_hyp(d):
        def m(o):
            o["hypotheses"]["H1_capability_gap"]["verdict"] = "NOT_SUPPORTED"
        mutate_json(d / "CPA_RUN_REPORT.json", m)

    def f_world(d):
        def m(o):
            o["salt2"]["unseen"]["instances"][3]["sha256"] = "0" * 64
        mutate_json(d / "CPA_WORLDS.json", m)

    def f_salt(d):
        def m(o):
            o["salt1"] = "x" * 64
        mutate_json(d / "SALTS.json", m)

    def f_mem_value(d):
        def m(o):
            o["salt1"]["entries"][5]["value"] = {"forged": True}
        mutate_json(d / "CPA_MEMORY.json", m)

    def f_mem_delete(d):
        def m(o):
            o["salt2"]["entries"].pop(10)
        mutate_json(d / "CPA_MEMORY.json", m)

    def f_retention(d):
        def m(o):
            o["measures"]["salt1"]["retention"]["replay_solved"] -= 3
        mutate_json(d / "CPA_RUN_REPORT.json", m)

    def f_missing(d):
        (d / "CPA_WORLDS.json").unlink()

    cases = [("verdict_flip", f_verdict), ("sealed_count", f_sealed), ("hypothesis_flip", f_hyp),
             ("instance_sha", f_world), ("salt_changed", f_salt), ("memory_value", f_mem_value),
             ("memory_entry_deleted", f_mem_delete), ("retention_count", f_retention), ("file_missing", f_missing)]

    def one(item):
        name, fn = item
        d = base / name
        shutil.copytree(A, d)
        fn(d)
        rc, _ = run(d)
        print(f"{name}: exit {rc} -> {'REJECTED' if rc != 0 else 'ACCEPTED (BAD)'}", flush=True)
        return {"case": name, "verifier_exit": rc, "rejected": rc != 0}

    with ThreadPoolExecutor(max_workers=len(cases)) as ex:
        results = list(ex.map(one, cases))

    out = {"schema": "cain42.capa.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "cases": results,
           "baseline_verifier": {"exit": rc, "output": out}}
    (ROOT / "artifacts/capa/CPA_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    shutil.copy2(ROOT / "artifacts/capa/CPA_TAMPER_RESULTS.json", A / "CPA_TAMPER_RESULTS.json")
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
