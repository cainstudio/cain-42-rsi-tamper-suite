#!/usr/bin/env python3
"""Tamper suite for the ACX bundle. Each case must make the standalone verifier fail."""
from __future__ import annotations

import gzip
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE = ROOT / "clawx-site/evidence/acx-surface-invariant-2026-11-29"
VER = BUNDLE / "verify_acx_offline.py"


def run(d: Path) -> int:
    return subprocess.run([sys.executable, "-I", str(VER), str(d)], capture_output=True, text=True).returncode


def main() -> None:
    cases = []
    for name in ("report_verdict", "row_bit", "hypothesis", "registry_state", "trace_summary", "prereg_salt", "signature"):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(BUNDLE, d)
            if name == "report_verdict":
                p = d / "ACX_REPORT.json"; o = json.loads(p.read_text()); o["verdict"] = "FORGED"; p.write_text(json.dumps(o, indent=1))
            elif name == "row_bit":
                p = d / "ACX_ROWS.json.gz"
                with gzip.open(p, "rt") as fh: rows = json.load(fh)
                rows[0]["correct"] = not rows[0]["correct"]
                with gzip.GzipFile(str(p), "wb", mtime=0) as fh: fh.write(json.dumps(rows).encode())
            elif name == "hypothesis":
                p = d / "ACX_REPORT.json"; o = json.loads(p.read_text()); o["hypotheses"]["H1_base_surface_fragility"]["verdict"] = "NOT_SUPPORTED"; p.write_text(json.dumps(o, indent=1))
            elif name == "registry_state":
                p = d / "ACX_CAPABILITY_REGISTRY.json"; o = json.loads(p.read_text()); o["records"]["acx.surface_invariant_causal_reading"]["promotion_status"] = "VERIFIED"; p.write_text(json.dumps(o, indent=1))
            elif name == "trace_summary":
                p = d / "ACX_OPERATIONAL_TRACE.json"; o = json.loads(p.read_text()); o["summary"]["capability_correct"] = 240; p.write_text(json.dumps(o, indent=1))
            elif name == "prereg_salt":
                p = d / "ACX_PREREGISTRATION.json"; o = json.loads(p.read_text()); o["salts"]["primary"] = "0" * 64; p.write_text(json.dumps(o, indent=1))
            elif name == "signature":
                p = d / "MANIFEST.json"; o = json.loads(p.read_text()); o["signature_b64"] = "00" * 64; p.write_text(json.dumps(o, indent=1))
            rc = run(d)
            cases.append({"case": name, "verifier_exit": rc, "rejected": rc != 0})
    out = {"schema": "cain42.acx.tamper.v1", "cases": cases, "all_rejected": all(c["rejected"] for c in cases)}
    (ROOT / "artifacts/acx/ACX_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    if not out["all_rejected"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
