#!/usr/bin/env python3
"""Tamper suite: every semantic mutation of the KSR-25L bundle must be rejected."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "clawx-site/evidence/ksr25l-long-horizon-memory-rsi-2026-12-02"
ART = ROOT / "artifacts/ksr25l"


def run(b: Path) -> int:
    p = subprocess.run([sys.executable, "-I", "verify_ksr25l_offline.py", str(b)],
                       cwd=b, capture_output=True, text=True)
    return p.returncode


def mutate(rows, results, freeze, manifest, sig, kind):
    if kind == "row_depth3":
        rows[0]["sealed_depth3"] = round(rows[0]["sealed_depth3"] + 0.2, 6)
    elif kind == "hyp_mean":
        results["hypotheses"][0]["stats"]["mean"] += 0.2
    elif kind == "verdict":
        results["verdict"] = "LONG_HORIZON_CONSOLIDATION_SUPPORTED"
    elif kind == "salt":
        results["salts_revealed"][0] = "attacker-salt"
    elif kind == "freeze_hash":
        results["freeze_sha256"] = "0" * 64
    elif kind == "manifest_hash":
        manifest["files"][sorted(manifest["files"])[0]] = "0" * 64
    elif kind == "signature":
        sig["signature_hex"] = "00" * 64


def main() -> None:
    kinds = ["row_depth3", "hyp_mean", "verdict", "salt", "freeze_hash", "manifest_hash", "signature"]
    out = []
    for kind in kinds:
        with tempfile.TemporaryDirectory() as td:
            b = Path(td) / "b"
            shutil.copytree(SRC, b)
            rows = json.loads((b / "KSR25L_ROWS.json").read_text())
            results = json.loads((b / "KSR25L_RESULTS.json").read_text())
            freeze = json.loads((b / "KSR25L_FREEZE.json").read_text())
            manifest = json.loads((b / "MANIFEST.json").read_text())
            sig = json.loads((b / "SIGNATURE.json").read_text())
            mutate(rows, results, freeze, manifest, sig, kind)
            (b / "KSR25L_ROWS.json").write_text(json.dumps(rows))
            (b / "KSR25L_RESULTS.json").write_text(json.dumps(results))
            (b / "MANIFEST.json").write_text(json.dumps(manifest))
            (b / "SIGNATURE.json").write_text(json.dumps(sig))
            rc = run(b)
            out.append({"mutation": kind, "exit": rc, "rejected": rc != 0})
    clean = run(SRC)
    report = {"schema": "cain42.ksr25l.tamper.v1", "clean_exit": clean,
              "rejected": sum(1 for x in out if x["rejected"]), "total": len(out), "mutations": out}
    (ART / "KSR25L_TAMPER.json").write_text(json.dumps(report, indent=1))
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    main()
