#!/usr/bin/env python3
"""E423-R tamper suite: every mutation is re-signed so the verifier must catch semantics.

A hash check alone is not enough. Each mutant is copied, edited, its manifest is recomputed
and signed with the study key, and the standalone verifier is run. Every mutant must fail.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e419m"
SRC = ROOT / "clawx-site/evidence/e423r-ranking-reliability-2026-11-27"
PRIV = Path("/root/.cain-e419m/e419m_signing_key.pem")
EXCLUDE = {"E419M_MANIFEST.json", "MANIFEST.json", "MERKLE_ROOT.txt", "E419M_PUBKEY.pem"}


def sha(b):
    return hashlib.sha256(b.encode() if isinstance(b, str) else b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(hs):
    l = sorted(hs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def reseal(d: Path):
    key = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man = json.loads((d / "E419M_MANIFEST.json").read_text())
    body = {k: v for k, v in man.items() if k != "signature"}
    files = {str(p.relative_to(d)): sha(p.read_bytes()) for p in d.rglob("*")
             if p.is_file() and str(p.relative_to(d)) not in EXCLUDE and "__pycache__" not in p.parts}
    body["files"] = files
    body["merkle_root"] = merkle(list(files.values()))
    (d / "E419M_MANIFEST.json").write_text(json.dumps({**body, "signature": key.sign(canon(body)).hex()}, indent=1))
    (d / "MANIFEST.json").write_text((d / "E419M_MANIFEST.json").read_text())
    (d / "MERKLE_ROOT.txt").write_text(body["merkle_root"] + "\n")


def run(d: Path) -> int:
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e419m_offline.py"), str(d)],
                       capture_output=True, text=True, timeout=900)
    return r.returncode


def mutate_row(d):
    p = d / "E419M_ROWS.json"
    j = json.loads(p.read_text())
    r = j["primary"]["truth"][0]
    r["accepted"] = 1 - int(r["accepted"])
    p.write_text(json.dumps(j, indent=1))


def mutate_memory(d):
    p = d / "E419M_MEMORY.json"
    j = json.loads(p.read_text())
    j["primary"]["entries"][0]["value"] = j["primary"]["entries"][0]["value"].replace("1", "0", 1)
    p.write_text(json.dumps(j, indent=1))


def mutate_rho(d):
    p = d / "E419M_RUN_REPORT.json"
    j = json.loads(p.read_text())
    j["analysis"]["primary"]["reliability"][1]["rho_out"] = round(
        j["analysis"]["primary"]["reliability"][1]["rho_out"] + 0.2, 6)
    p.write_text(json.dumps(j, indent=1))


def mutate_verdict(d):
    p = d / "E419M_RUN_REPORT.json"
    j = json.loads(p.read_text())
    j["hypotheses"]["H1_eight_is_unreliable"]["verdict"] = "SUPPORTED"
    p.write_text(json.dumps(j, indent=1))


def mutate_class(d):
    p = d / "E419M_ANALYSIS.json"
    j = json.loads(p.read_text())
    j["primary"]["classes"][0]["mean"] = round(j["primary"]["classes"][0]["mean"] + 0.1, 6)
    p.write_text(json.dumps(j, indent=1))


def delete_v1(d):
    (d / "E419M_V1_DIAGNOSTIC.json").unlink()


def mutate_salt(d):
    p = d / "E419M_SALTS.json"
    j = json.loads(p.read_text())
    j["primary"] = "0" * 64
    p.write_text(json.dumps(j, indent=1))


def mutate_spot(d):
    p = d / "E419M_RUN_REPORT.json"
    j = json.loads(p.read_text())
    j["campaign"]["primary"]["spot"][2]["p_detect_20bad"] = 0.5
    p.write_text(json.dumps(j, indent=1))


def mutate_exploratory(d):
    p = d / "E419M_EXPLORATORY.json"
    j = json.loads(p.read_text())
    j["finding"]["top1_agreement_at_40"]["replication"] = 1.0
    p.write_text(json.dumps(j, indent=1))


def mutate_pub(d):
    p = d / "E419M_MEMORY.json"
    j = json.loads(p.read_text())
    a = next(iter(j["primary"]["pubs"]))
    j["primary"]["pubs"][a] = "00" * 32
    p.write_text(json.dumps(j, indent=1))


MUTS = [("row_accepted", mutate_row), ("memory_value", mutate_memory), ("reported_rho", mutate_rho),
        ("verdict_flip", mutate_verdict), ("class_mean", mutate_class), ("delete_v1", delete_v1),
        ("salt", mutate_salt), ("fabrication_probability", mutate_spot), ("exploratory", mutate_exploratory),
        ("pubkey", mutate_pub)]


def main():
    results = []
    for name, fn in MUTS:
        tmp = Path(tempfile.mkdtemp(prefix="e423r-t-"))
        d = tmp / "b"
        shutil.copytree(SRC, d)
        fn(d)
        reseal(d)
        rc = run(d)
        results.append({"mutation": name, "verifier_exit": rc, "rejected": rc != 0})
        shutil.rmtree(tmp, ignore_errors=True)
    out = {"count": len(results), "rejected": sum(1 for r in results if r["rejected"]),
           "results": results, "note": "every mutant is re-signed; a failure is semantic, not a hash mismatch"}
    (A / "E419M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
