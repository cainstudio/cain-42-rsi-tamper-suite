#!/usr/bin/env python3
"""Generate E406-M tamper fixtures and prove the standalone verifier rejects every one."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e406m"
B = A / "bundle"
VER = ROOT / "scripts/evolution406m/verify_e406m_offline.py"


def run(d: Path) -> int:
    return subprocess.run([sys.executable, "-I", str(d / "verify_e406m_offline.py"), str(d)],
                          capture_output=True, text=True).returncode


def main() -> int:
    if not B.exists():
        raise SystemExit("build the bundle first")
    base = Path(tempfile.mkdtemp(prefix="e406m-tamper-"))
    results = []

    def case(name, mutate):
        d = base / name
        shutil.copytree(B, d)
        mutate(d)
        rc = run(d)
        results.append({"case": name, "verifier_returncode": rc, "rejected": rc != 0})

    def jload(p):
        return json.loads(p.read_text())

    def jdump(p, o):
        p.write_text(json.dumps(o, indent=1))

    case("sealed_score", lambda d: (
        (lambda r: (r["summary"]["TEAM_MEM"]["final"][0].__setitem__("sealed", 99.0), jdump(d / "E406-M_RUN_REPORT.json", r)))(jload(d / "E406-M_RUN_REPORT.json"))
    ))
    case("mean_gain", lambda d: (
        (lambda r: (r["summary"]["TEAM_MEM"].__setitem__("mean_gain", 9.0), jdump(d / "E406-M_RUN_REPORT.json", r)))(jload(d / "E406-M_RUN_REPORT.json"))
    ))
    case("dev_score_row", lambda d: (
        (lambda r: (r["rows"][0].__setitem__("dev_score", 0.0), jdump(d / "E406-M_RUN_REPORT.json", r)))(jload(d / "E406-M_RUN_REPORT.json"))
    ))
    case("hypothesis_flip", lambda d: (
        (lambda r: (r["hypotheses"]["H1_capability"].__setitem__("verdict", "SUPPORTED"), jdump(d / "E406-M_RUN_REPORT.json", r)))(jload(d / "E406-M_RUN_REPORT.json"))
    ))
    case("salt_revealed", lambda d: (
        (lambda s: (s.__setitem__("primary", "00" * 32), jdump(d / "E406-M_SALT_REVEALED.json", s)))(jload(d / "E406-M_SALT_REVEALED.json"))
    ))
    case("ledger_payload", lambda d: (
        (lambda l: (l["rows"][0]["payload"].__setitem__("candidate", "P999"), jdump(d / "E406-M_LEDGER.json", l)))(jload(d / "E406-M_LEDGER.json"))
    ))
    case("ledger_sig", lambda d: (
        (lambda l: (l["rows"][0].__setitem__("sig", ("0" if l["rows"][0]["sig"][0] != "0" else "1") + l["rows"][0]["sig"][1:]), jdump(d / "E406-M_LEDGER.json", l)))(jload(d / "E406-M_LEDGER.json"))
    ))
    case("ledger_truncate", lambda d: (
        (lambda l: (l["rows"].pop(), jdump(d / "E406-M_LEDGER.json", l)))(jload(d / "E406-M_LEDGER.json"))
    ))
    case("manifest_signature", lambda d: (
        (lambda m: (m.__setitem__("signature", ("0" if m["signature"][0] != "0" else "1") + m["signature"][1:]), jdump(d / "MANIFEST.json", m)))(jload(d / "MANIFEST.json"))
    ))
    case("manifest_file_hash", lambda d: (
        (lambda m: (m["files"].__setitem__("E406-M_PUBLIC_SUMMARY.md", "00" * 32), jdump(d / "MANIFEST.json", m)))(jload(d / "MANIFEST.json"))
    ))
    shutil.rmtree(base, ignore_errors=True)
    out = {"schema": "cain42.e406m.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "cases": results}
    (A / "E406-M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
