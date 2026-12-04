#!/usr/bin/env python3
"""Tamper suite for the GENESIS-2 bundle: every mutation must make the verifier fail."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "clawx-site/evidence/genesis2-pure-rsi-2026-11-29"


def run(d):
    r = subprocess.run([sys.executable, "-I", str(Path(d) / "verify_genesis2_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


def mutate(name, fn):
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"
        shutil.copytree(SRC, d)
        fn(d)
        rc, out = run(d)
        ok = rc != 0
        print(("REJECTED " if ok else "MISSED   ") + name)
        return ok


def json_edit(file, edit):
    def f(d):
        p = d / file
        o = json.loads(p.read_text())
        edit(o)
        p.write_text(json.dumps(o, indent=1, sort_keys=True))
    return f


def main():
    cases = [
        ("verdict", json_edit("GENESIS2_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "GENESIS2_RSI_SUPPORTED"))),
        ("hypothesis flip", json_edit("GENESIS2_RUN_REPORT.json",
                                      lambda o: o["hypotheses"]["H4_generated_beats_ladder"].__setitem__("pass", False))),
        ("a solved row", json_edit("GENESIS2_RUN_REPORT.json",
                                   lambda o: o["results"][o["design"]["salts"][0]]["0"]["RSI"]["generations"][-1].__setitem__("sealed_solved", 99))),
        ("chain signature", json_edit("CHAINS.json",
                                      lambda o: o[next(iter(o))][0].__setitem__("sig", "00" * 64))),
        ("revealed salt", json_edit("SALTS.revealed.json", lambda o: o["salts"].__setitem__(0, "tampered"))),
        ("report byte", lambda d: (d / "REPORT.md").write_text((d / "REPORT.md").read_text() + "\n")),
        ("merkle root", lambda d: (d / "MERKLE_ROOT.txt").write_text("f" * 64 + "\n")),
        ("manifest file entry", json_edit("MANIFEST.json", lambda o: o["files"].pop(next(iter(o["files"]))))),
    ]
    good = [mutate(n, f) for n, f in cases]
    print(f"{sum(good)}/{len(good)} mutations rejected")
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
