#!/usr/bin/env python3
"""Tamper suite for the Shared Memory RSI bundle: every mutation must be rejected."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/shared-memory-rsi"
B = A / "bundle"
VER = "verify_smr_offline.py"


def run(d: Path) -> int:
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)],
                          capture_output=True, text=True).returncode


def mutate(d: Path, rel: str, fn) -> None:
    p = d / rel
    obj = json.loads(p.read_text())
    fn(obj)
    p.write_text(json.dumps(obj, indent=1))


def main() -> int:
    assert B.exists(), "bundle missing"
    results = []
    cases = []

    def case(name, rel, fn):
        cases.append((name, rel, fn))

    case("verdict", "SMR_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "SHARED_MEMORY_COMPOUNDING_SUPPORTED_X"))
    case("rows_auc", "SMR_ROWS.json", lambda o: o["rows"][0]["dev"].__setitem__(
        "accepted", (int(o["rows"][0]["dev"].get("accepted", 0)) + 1) % 6))
    case("sealed_mean", "SMR_SEALED.json", lambda o: o["sealed"]["shared|primary"][0]["dev"].__setitem__(
        "accepted", int(o["sealed"]["shared|primary"][0]["dev"]["accepted"]) + 1))
    case("memory_value", "SMR_MEMORY.json", lambda o: o["memories"][0]["rows"][0].__setitem__(
        "value", "TAMPERED"))
    case("poison_control", "SMR_RUN_REPORT.json", lambda o: o["poison"].__setitem__(
        "governed_reverify_dev_accepted", 99))
    case("manifest_hash", "SMR_MANIFEST.json", lambda o: next(iter(o["files"])).__class__ and
         o["files"].__setitem__(next(iter(o["files"])), "0" * 64))

    for name, rel, fn in cases:
        tmp = Path(tempfile.mkdtemp(prefix=f"smr-tamper-{name}-"))
        d = tmp / "bundle"
        shutil.copytree(B, d)
        mutate(d, rel, fn)
        rc = run(d)
        results.append({"case": name, "file": rel, "verifier_returncode": rc, "rejected": rc != 0})
        shutil.rmtree(tmp, ignore_errors=True)

    # signature tamper: flip a byte in the manifest signature
    tmp = Path(tempfile.mkdtemp(prefix="smr-tamper-sig-"))
    d = tmp / "bundle"
    shutil.copytree(B, d)
    m = json.loads((d / "SMR_MANIFEST.json").read_text())
    s = m["signature"]
    m["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
    (d / "SMR_MANIFEST.json").write_text(json.dumps(m, indent=1))
    rc = run(d)
    results.append({"case": "manifest_signature", "file": "SMR_MANIFEST.json",
                    "verifier_returncode": rc, "rejected": rc != 0})
    shutil.rmtree(tmp, ignore_errors=True)

    rejected = sum(1 for r in results if r["rejected"])
    out = {"schema": "cain42.smr.tamper.v1", "count": len(results), "rejected": rejected,
           "all_rejected": rejected == len(results), "cases": results}
    (A / "SMR_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    for root in (ROOT / "clawx-site", ROOT / "platform-gateway/frontend",
                 ROOT / "integrations/huggingface-space"):
        (root / "smr-tamper.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if rejected == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
