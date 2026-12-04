#!/usr/bin/env python3
"""GROW-1 tamper suite: mutate a copy of the record and require the verifier
to reject it.  Prints one line per mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SRC = Path(__file__).resolve().parent
VER = SRC / "GROW_VERIFY.py"


def run(d: Path):
    r = subprocess.run([sys.executable, str(VER), str(d)], capture_output=True, text=True)
    return r.returncode == 0


def load(p): return json.loads(p.read_text())
def dump(p, o): p.write_text(json.dumps(o, indent=1, sort_keys=True))


def main():
    cases = []

    def case(name, fn):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for f in ("GROW_RUN_REPORT.json", "GROW_PREREGISTRATION.json",
                      "GROW_ENGINE_FREEZE.json", "SALTS.revealed.json", "GROW_ROWS.json"):
                shutil.copy(SRC / f, d / f)
            fn(d)
            accepted = run(d)
            cases.append({"mutation": name, "accepted": accepted})
            print(f"{name:38s} {'ACCEPTED (BAD)' if accepted else 'rejected'}")

    def m_verdict(d):
        p = d / "GROW_RUN_REPORT.json"; o = load(p); o["verdict"] = "CONFIRMATORY"; dump(p, o)

    def m_mean(d):
        p = d / "GROW_RUN_REPORT.json"; o = load(p)
        s = list(o["sealed_means"])[0]; a = list(o["sealed_means"][s])[0]
        o["sealed_means"][s][a] += 0.5; dump(p, o)

    def m_hyp(d):
        p = d / "GROW_RUN_REPORT.json"; o = load(p)
        o["hypotheses"]["H2_E_gt_matched"]["mean"] = 0.5; dump(p, o)

    def m_row(d):
        p = d / "GROW_ROWS.json"; o = load(p)
        o["rows"][0]["yield"] += 1.0; dump(p, o)

    def m_salt(d):
        p = d / "SALTS.revealed.json"; o = load(p); o["salts"][0] = "0" * 32; dump(p, o)

    def m_n(d):
        p = d / "GROW_RUN_REPORT.json"; o = load(p); o["n_sealed"] = 120; dump(p, o)

    def m_del(d):
        p = d / "GROW_ROWS.json"; o = load(p); o["rows"] = o["rows"][:-1]; dump(p, o)

    def m_status(d):
        p = d / "GROW_RUN_REPORT.json"; o = load(p); o["status"] = "AGI: ACHIEVED"; dump(p, o)

    for n, f in (("verdict flip", m_verdict), ("sealed mean +0.5", m_mean),
                 ("hypothesis mean forged", m_hyp), ("row yield +1", m_row),
                 ("salt swapped", m_salt), ("n_sealed shrunk", m_n),
                 ("row deleted", m_del), ("status line forged", m_status)):
        case(n, f)

    bad = [c for c in cases if c["accepted"]]
    out = {"cases": cases, "rejected": len(cases) - len(bad), "accepted": len(bad)}
    (SRC / "GROW_TAMPER.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
