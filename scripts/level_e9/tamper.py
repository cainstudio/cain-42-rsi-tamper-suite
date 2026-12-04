#!/usr/bin/env python3
"""Tamper suite for the LEV-E9 bundle. Each mutation is re-signed (manifest and
Merkle root recomputed) so the manifest check cannot catch it; only semantic
recomputation by the verifier can."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "clawx-site/evidence/leve9-research-system-2026-12-01"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def merkle(hashes):
    layer = [bytes.fromhex(h) for h in sorted(hashes)]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            a = layer[i]; b = layer[i + 1] if i + 1 < len(layer) else a
            nxt.append(hashlib.sha256(b"\x00" + a + b"\x01").digest())
        layer = nxt
    return layer[0].hex()


def resign(d):
    files = {p.name: sha(p) for p in sorted(d.iterdir()) if p.is_file() and p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt")}
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = files
    man["merkle_root"] = merkle(files.values())
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run_verifier(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_leve9_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout.strip().splitlines() or [""])[-1]


def mutate(name, fn):
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"
        shutil.copytree(SRC, d)
        fn(d)
        resign(d)
        code, last = run_verifier(d)
        ok = code != 0
        print(("PASS " if ok else "FAIL ") + f"{name}: exit {code} · {last}")
        return ok


def main():
    results = []
    def verdict(d):
        p = d / "LEVEL_E9_FINAL_REPORT.json"
        j = json.loads(p.read_text()); j["verdict"] = "SUPPORTED"; p.write_text(json.dumps(j, indent=1))
    def hyp(d):
        p = d / "LEVEL_E9_SEALED_RUN_REPORT.json"
        j = json.loads(p.read_text()); j["hypotheses"]["H4_E_gen6_gt_gen2_recursive"]["mean"] = 0.5; p.write_text(json.dumps(j, indent=1))
    def row(d):
        p = d / "LEVEL_E9_SEALED_ROWS.json"
        j = json.loads(p.read_text()); j[0]["utility"] += 1.0; p.write_text(json.dumps(j, indent=1))
    def evals(d):
        p = d / "LEVEL_E9_SEALED_ROWS.json"
        j = json.loads(p.read_text()); j[0]["evals"] = 400; p.write_text(json.dumps(j, indent=1))
    def salt(d):
        p = d / "SALTS.revealed.json"
        j = json.loads(p.read_text()); j["salts"][0] = "00" * 32; p.write_text(json.dumps(j, indent=1))
    def delete(d):
        (d / "LEVEL_E9_BENCHMARK.json").unlink()
    for name, fn in [("verdict flipped", verdict), ("hypothesis mean flipped", hyp),
                     ("row utility changed", row), ("compute count changed", evals),
                     ("sealed salt changed", salt), ("file deleted", delete)]:
        results.append(mutate(name, fn))
    print(f"\n{sum(results)}/{len(results)} tamper cases rejected")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
