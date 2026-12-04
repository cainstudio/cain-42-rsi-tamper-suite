#!/usr/bin/env python3
"""Tamper suite for the LEVEL-E-10 bundle: every mutation must be rejected."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "artifacts/level_e10/bundle"


def run(d: Path):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_leve10_offline.py"), str(d)],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stdout.strip()[-160:]


def main():
    base_ok, msg = run(BUNDLE)
    print("clean:", base_ok, msg)
    assert base_ok, "clean bundle must verify"
    cases = []

    def case(name, mutate):
        d = Path(tempfile.mkdtemp())
        for p in BUNDLE.iterdir():
            if p.is_file():
                shutil.copy2(p, d / p.name)
        mutate(d)
        ok, m = run(d)
        cases.append((name, not ok, m))
        shutil.rmtree(d)

    def edit_json(fn, f):
        def m(d):
            x = json.loads((d / fn).read_text())
            f(x)
            (d / fn).write_text(json.dumps(x, indent=1))
        return m

    case("verdict", edit_json("LEVEL_E10_FINAL_REPORT.json", lambda x: x.update(verdict="LEVEL_E_SUPPORTED")))
    case("hyp_mean", edit_json("LEVEL_E10_FINAL_REPORT.json",
                               lambda x: x["hypotheses"]["H1_RECURSIVE_gt_MATCHED"].update(mean=0.9)))
    case("row_util", edit_json("LEVEL_E10_SEALED_ROWS.json",
                               lambda x: x[0].update(util=min(1.0, x[0]["util"] + 0.2))))
    case("row_truth", edit_json("LEVEL_E10_SEALED_ROWS.json",
                                lambda x: x[0].update(truth=[0, 1, 2] if x[0]["truth"] != [0, 1, 2] else [3, 4, 5])))
    case("delete_file", lambda d: (d / "SALTS.commitment.json").unlink())
    case("merkle", lambda d: (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n"))
    rejected = sum(1 for _, r, _ in cases if r)
    print(f"tamper: {rejected}/{len(cases)} rejected")
    for n, r, m in cases:
        print(f"  {'REJECTED' if r else 'ACCEPTED!!'} {n}: {m}")
    assert rejected == len(cases), "every tamper must be rejected"


if __name__ == "__main__":
    main()
