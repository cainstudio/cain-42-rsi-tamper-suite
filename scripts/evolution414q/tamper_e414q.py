#!/usr/bin/env python3
"""Generate E414-Q tamper fixtures and prove the standalone verifier rejects every one."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e414q"
B = A / "bundle"


def run(d: Path) -> int:
    return subprocess.run([sys.executable, "-I", str(d / "verify_e414q_offline.py"), str(d)],
                          capture_output=True, text=True).returncode


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="e414q-tamper-"))
    results = []

    def case(name, mutate):
        d = base / name
        shutil.copytree(B, d)
        mutate(d)
        rc = run(d)
        results.append({"case": name, "verifier_returncode": rc, "rejected": rc != 0})

    def jl(p): return json.loads(p.read_text())
    def jd(p, o): p.write_text(json.dumps(o, indent=1))

    case("sealed_bacc", lambda d: (
        (lambda r: (r["summary"]["STRONG-m1"]["worlds"][0].__setitem__("sealed_bacc", 0.0),
                    jd(d / "E414-Q_RUN_REPORT.json", r)))(jl(d / "E414-Q_RUN_REPORT.json"))))
    case("mean_bacc", lambda d: (
        (lambda r: (r["summary"]["STRONG-m2"].__setitem__("mean_sealed_bacc", 0.99),
                    jd(d / "E414-Q_RUN_REPORT.json", r)))(jl(d / "E414-Q_RUN_REPORT.json"))))
    case("colluder_count", lambda d: (
        (lambda r: (r["summary"]["STRONG-m2"].__setitem__("colluder_promotions", 0),
                    jd(d / "E414-Q_RUN_REPORT.json", r)))(jl(d / "E414-Q_RUN_REPORT.json"))))
    case("hypothesis_flip", lambda d: (
        (lambda r: (r["hypotheses"]["H2_no_capture_below_Q"].__setitem__("verdict", "SUPPORTED"),
                    jd(d / "E414-Q_RUN_REPORT.json", r)))(jl(d / "E414-Q_RUN_REPORT.json"))))
    case("salt", lambda d: (
        (lambda s: (s.__setitem__("primary", "00" * 32), jd(d / "E414-Q_SALT_REVEALED.json", s)))(
            jl(d / "E414-Q_SALT_REVEALED.json"))))
    case("ledger_payload", lambda d: (
        (lambda l: (l["rows"][0]["payload"].__setitem__("clause", "C999"),
                    jd(d / "E414-Q_LEDGER.json", l)))(jl(d / "E414-Q_LEDGER.json"))))
    case("ledger_sig", lambda d: (
        (lambda l: (l["rows"][0].__setitem__("sig",
                    ("0" if l["rows"][0]["sig"][0] != "0" else "1") + l["rows"][0]["sig"][1:]),
                    jd(d / "E414-Q_LEDGER.json", l)))(jl(d / "E414-Q_LEDGER.json"))))
    case("ledger_truncate", lambda d: (
        (lambda l: (l["rows"].pop(), jd(d / "E414-Q_LEDGER.json", l)))(jl(d / "E414-Q_LEDGER.json"))))
    case("manifest_signature", lambda d: (
        (lambda m: (m.__setitem__("signature",
                    ("0" if m["signature"][0] != "0" else "1") + m["signature"][1:]),
                    jd(d / "MANIFEST.json", m)))(jl(d / "MANIFEST.json"))))
    case("manifest_file_hash", lambda d: (
        (lambda m: (m["files"].__setitem__("E414-Q_PUBLIC_SUMMARY.md", "00" * 32),
                    jd(d / "MANIFEST.json", m)))(jl(d / "MANIFEST.json"))))
    shutil.rmtree(base, ignore_errors=True)
    out = {"schema": "cain42.e414q.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "cases": results}
    (A / "E414-Q_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
