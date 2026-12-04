#!/usr/bin/env python3
"""Tamper suite for META-1. Every mutation must make the standalone verifier fail.

The verifier re-derives the campaign, so the cases run concurrently (one subprocess each).
"""
import json, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/meta/bundle"
V = "verify_meta_offline.py"


def run(b):
    p = subprocess.run([sys.executable, str(b / V), str(b)], capture_output=True, text=True, timeout=1800)
    return p.returncode


def edit(path: Path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


CASES = {}


def case(name):
    def deco(fn):
        CASES[name] = fn
        return fn
    return deco


@case("verdict_flipped")
def _(d):
    edit(d / "META_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "META_RECURSIVE_IMPROVEMENT_SUPPORTED"))


@case("H3_flipped")
def _(d):
    edit(d / "META_RUN_REPORT.json",
         lambda o: o["hypotheses"]["H3_level3_improver_improved"].__setitem__("verdict", "NOT_SUPPORTED"))


@case("row_sealed")
def _(d):
    def m(o):
        o["by_lineage"]["L1"]["generations"]["G3_conditional"]["rows"][4]["sealed"] = 0.0
    edit(d / "META_RUN_REPORT.json", m)


@case("row_cost")
def _(d):
    def m(o):
        o["by_lineage"]["L2"]["generations"]["G2_pipeline"]["rows"][7]["cost"] += 3
    edit(d / "META_RUN_REPORT.json", m)


@case("theta_swapped")
def _(d):
    def m(o):
        o["by_lineage"]["L0"]["generations"]["G3_conditional"]["theta"] = {"kind": "atomic", "op": "BASE"}
    edit(d / "META_RUN_REPORT.json", m)


@case("meta_table")
def _(d):
    def m(o):
        r = o["by_lineage"]["L1"]["meta_rows"][2]
        k = next(iter(r["atomic_dev"]))
        r["atomic_dev"][k] = 0.0
    edit(d / "META_RUN_REPORT.json", m)


@case("hyp_detail")
def _(d):
    def m(o):
        o["hypotheses"]["H1_level1_cognitive_gain"]["detail"]["L0"]["g1"] = 0.99
    edit(d / "META_RUN_REPORT.json", m)


@case("record_payload")
def _(d):
    def m(o):
        o[3]["payload"]["sealed_mean"] = 0.999
    edit(d / "L0_entries.json", m)


@case("record_signature")
def _(d):
    def m(o):
        s = o[2]["sig"]
        o[2]["sig"] = ("0" if s[0] != "0" else "1") + s[1:]
    edit(d / "L2_entries.json", m)


@case("salt_commitment")
def _(d):
    def m(o):
        k = next(iter(o["salt_commitments"]))
        o["salt_commitments"][k] = "0" * 64
    edit(d / "META_ENGINE_FREEZE.json", m)


@case("manifest_hash")
def _(d):
    def m(o):
        k = sorted(o["files"])[0]
        o["files"][k] = "0" * 64
    edit(d / "MANIFEST.json", m)


@case("file_missing")
def _(d):
    (d / "META_LIMITATIONS.md").unlink()


@case("prereg_unfrozen")
def _(d):
    edit(d / "META_PREREGISTRATION.json", lambda o: o.__setitem__("frozen_before_sealed_run", False))


def one(name, fn):
    base = Path(tempfile.mkdtemp(prefix=f"meta_tamper_{name}_"))
    b = base / "bundle"
    shutil.copytree(A, b)
    fn(b)
    rc = run(b)
    shutil.rmtree(base, ignore_errors=True)
    return name, rc != 0


def main():
    if not (A / V).exists():
        raise SystemExit(f"bundle not built: {A}")
    rc = run(A)
    if rc != 0:
        raise SystemExit(f"BASELINE_VERIFIER_FAILED {rc}")
    with ThreadPoolExecutor(max_workers=4) as ex:
        res = list(ex.map(lambda kv: one(*kv), CASES.items()))
    out = {"schema": "cain42.meta.tamper.v1", "count": len(res), "rejected": sum(1 for _, ok in res if ok),
           "cases": [{"case": n, "rejected": ok} for n, ok in res]}
    (ROOT / "artifacts/meta/META_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    if out["rejected"] != out["count"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
