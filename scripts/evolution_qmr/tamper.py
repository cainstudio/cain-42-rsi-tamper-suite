#!/usr/bin/env python3
"""Tamper suite for the Quorum-Attested Shared Memory RSI bundle."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/quorum-memory-rsi"
B = A / "bundle"
VER = "verify_qmr_offline.py"


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)],
                          capture_output=True, text=True).returncode


def first_attempt(o, att=False, lie=False):
    for arm in o["arms"].values():
        for a in arm["attempts"]:
            if not a.get("attempted"):
                continue
            if att and not a.get("attestations"):
                continue
            if lie and not a.get("is_lie"):
                continue
            return a
    return None


def main():
    cases = []
    cases.append(("verdict", "QMR_RUN_REPORT.json",
                  lambda o: o.__setitem__("verdict", "QUORUM_ATTESTATION_LAW_SUPPORTED_X")))
    cases.append(("rows_worlds", "QMR_ROWS.json",
                  lambda o: o["rows"][0]["dev"].__setitem__("per_world", [])))
    cases.append(("sealed", "QMR_SEALED.json",
                  lambda o: o["sealed"]["verify|primary"][0]["dev"].__setitem__(
                      "accepted", int(o["sealed"]["verify|primary"][0]["dev"]["accepted"]) + 1)))
    cases.append(("memory_value", "QMR_MEMORY.json",
                  lambda o: o["memories"][0]["rows"][0].__setitem__("value", "TAMPERED")))
    cases.append(("poison_key", "QMR_MEMORY.json", lambda o: o.__setitem__("poison_key", "0" * 64)))
    cases.append(("manifest_hash", "QMR_MANIFEST.json",
                  lambda o: o["files"].__setitem__(next(iter(o["files"])), "0" * 64)))
    cases.append(("adoption_decision", "QMR_ADOPTION.json",
                  lambda o: first_attempt(o, lie=True).__setitem__(
                      "adopted", not first_attempt(o, lie=True)["adopted"])))
    cases.append(("confirmation_count", "QMR_ADOPTION.json",
                  lambda o: first_attempt(o, att=True).__setitem__(
                      "confirmations", int(first_attempt(o, att=True)["confirmations"]) + 1)))

    results = []
    for name, rel, fn in cases:
        tmp = Path(tempfile.mkdtemp(prefix=f"qmr-t-{name}-"))
        d = tmp / "bundle"
        shutil.copytree(B, d)
        p = d / rel
        o = json.loads(p.read_text())
        fn(o)
        p.write_text(json.dumps(o, indent=1))
        rc = run(d)
        results.append({"case": name, "file": rel, "verifier_returncode": rc, "rejected": rc != 0})
        shutil.rmtree(tmp, ignore_errors=True)
    tmp = Path(tempfile.mkdtemp(prefix="qmr-t-sig-"))
    d = tmp / "bundle"
    shutil.copytree(B, d)
    m = json.loads((d / "QMR_MANIFEST.json").read_text())
    m["signature"] = ("0" if m["signature"][0] != "0" else "1") + m["signature"][1:]
    (d / "QMR_MANIFEST.json").write_text(json.dumps(m, indent=1))
    rc = run(d)
    results.append({"case": "manifest_signature", "file": "QMR_MANIFEST.json",
                    "verifier_returncode": rc, "rejected": rc != 0})
    shutil.rmtree(tmp, ignore_errors=True)
    out = {"schema": "cain42.qmr.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]),
           "all_rejected": all(r["rejected"] for r in results), "cases": results}
    (A / "QMR_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    for root in (ROOT / "clawx-site", ROOT / "platform-gateway/frontend", ROOT / "integrations/huggingface-space"):
        (root / "qmr-tamper.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
