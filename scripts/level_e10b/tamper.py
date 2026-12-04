#!/usr/bin/env python3
"""Tamper suite for the ROR-2 bundle: every mutation must be rejected."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "artifacts/level_e10b/bundle"


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_leve10b_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip()[-140:]


def main():
    base, msg = run(BUNDLE)
    print("clean:", base, msg)
    assert base
    cases = []

    def case(name, fn):
        d = Path(tempfile.mkdtemp())
        for p in BUNDLE.iterdir():
            if p.is_file():
                shutil.copy2(p, d / p.name)
        fn(d)
        okc, m = run(d)
        cases.append((name, not okc, m))
        shutil.rmtree(d)

    def ej(fn, f):
        def m(d):
            x = json.loads((d / fn).read_text()); f(x); (d / fn).write_text(json.dumps(x, indent=1))
        return m

    case("verdict", ej("LEVEL_E10B_FINAL_REPORT.json", lambda x: x.update(verdict="COMPOUNDING_CONTINUES")))
    case("hyp_mean", ej("LEVEL_E10B_FINAL_REPORT.json",
                        lambda x: x["hypotheses"]["H1_gen8_gt_gen5_third_visit"].update(mean=0.9)))
    case("row_util", ej("LEVEL_E10B_SEALED_ROWS.json",
                        lambda x: x[0].update(util=min(1.0, x[0]["util"] + 0.2))))
    case("row_truth", ej("LEVEL_E10B_SEALED_ROWS.json",
                         lambda x: x[0].update(truth=[0, 1, 2] if x[0]["truth"] != [0, 1, 2] else [3, 4, 5])))
    case("delete_file", lambda d: (d / "SALTS.commitment.json").unlink())
    case("merkle", lambda d: (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n"))
    rej = sum(1 for _, r, _ in cases if r)
    print(f"tamper: {rej}/{len(cases)} rejected")
    for n, r, m in cases:
        print(f"  {'REJECTED' if r else 'ACCEPTED!!'} {n}")
    assert rej == len(cases)


if __name__ == "__main__":
    main()
