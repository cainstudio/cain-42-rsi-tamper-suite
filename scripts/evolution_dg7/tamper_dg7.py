#!/usr/bin/env python3
"""DG7 tamper suite: every mutation must be rejected by the standalone verifier."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "artifacts/dg7" / "bundle"


def run(bundle):
    p = subprocess.run([sys.executable, str(bundle / "verify_dg7_offline.py"), str(bundle)],
                       capture_output=True, text=True)
    return p.returncode != 0


def mutate(name, fn):
    d = Path(tempfile.mkdtemp(prefix="dg7-tamper-"))
    b = d / "bundle"
    shutil.copytree(SRC, b)
    fn(b)
    rejected = run(b)
    shutil.rmtree(d, ignore_errors=True)
    return {"case": name, "rejected": rejected}


def edit(b, rel, fn):
    p = b / rel
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d, indent=1, sort_keys=True))


def main():
    cases = []
    cases.append(mutate("verdict", lambda b: edit(b, "DG7_RUN_REPORT.json",
                                                  lambda d: d.__setitem__("verdict", "DECISION_GRADE_DISCOVERY_SUPPORTED" if d["verdict"] != "DECISION_GRADE_DISCOVERY_SUPPORTED" else "PARTIAL"))))
    cases.append(mutate("hypothesis", lambda b: edit(b, "DG7_RUN_REPORT.json",
                                                    lambda d: d["hypotheses"]["H1_decide_promotes_more_true_than_halving"].__setitem__("supported", not d["hypotheses"]["H1_decide_promotes_more_true_than_halving"]["supported"]))))
    cases.append(mutate("cell", lambda b: edit(b, "DG7_RUN_REPORT.json",
                                               lambda d: d["cells"][next(iter(d["cells"]))].__setitem__("mean_true", 3.0))))
    cases.append(mutate("row", lambda b: edit(b, "DG7_ROWS.json",
                                              lambda d: d["rows"][0].__setitem__("true_found", 3))))
    cases.append(mutate("salt", lambda b: edit(b, "SALTS.revealed.json",
                                               lambda d: d.__setitem__("salts", ["0" * 32, "1" * 32]))))
    cases.append(mutate("governance", lambda b: edit(b, "DG7_RUN_REPORT.json",
                                                     lambda d: d["governance"].__setitem__("tamper_detected", False))))
    cases.append(mutate("decidability", lambda b: edit(b, "DG7_RUN_REPORT.json",
                                                       lambda d: d["decidability"][next(iter(d["decidability"]))].__setitem__("mean", 99.0))))
    cases.append(mutate("manifest", lambda b: edit(b, "MANIFEST.json",
                                                   lambda d: d["files"].__setitem__(next(iter(d["files"])), "0" * 64))))
    cases.append(mutate("delete", lambda b: (b / "LIMITATIONS.md").unlink()))
    out = {"schema": "cain42.dg7.tamper.v1", "cases": cases,
           "rejected": sum(1 for c in cases if c["rejected"]), "total": len(cases)}
    (ROOT / "artifacts/dg7/DG7_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["total"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
