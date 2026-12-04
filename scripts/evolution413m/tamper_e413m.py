#!/usr/bin/env python3
"""E413-M tamper suite: 12 semantic mutations, re-signed with the bundle key, must be rejected.

Each mutation is applied to a clean copy, the manifest is rebuilt and re-signed with the
real bundle key, and the standalone verifier is run. A PASS means every mutation was
detected by recomputation, not merely by a broken hash.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e413m"
B = A / "bundle"
PRIV = Path("/root/.cain-e413m")
WORK = Path("/tmp/e413m-tamper")
EX = {"E413-M_MANIFEST.json", "E413-M_SIGNED_BODY.json", "E413-M_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E413-M_OMEGA_SEAL.json",
      "E413-M_TAMPER_RESULTS.json"}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e413m_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E413-M_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E413-M_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E413-M_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d: Path, name: str, fn) -> None:
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


MUTATIONS = ["verdict_flip", "h1_flip", "curve_verified_gen2", "champion_claimed_gen1",
             "poison_claim_score", "poison_verification_accepted", "probe_ok",
             "prereg_salt", "salt_revealed", "memory_row_payload", "headline_primary",
             "checkpoint_hash"]


def apply(d: Path, name: str) -> None:
    if name == "verdict_flip":
        rw(d, "E413-M_RUN_REPORT.json", lambda o: o.update(verdict="NOT_SUPPORTED"))
    elif name == "h1_flip":
        rw(d, "E413-M_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H1"].update(verdict="SUPPORTED"))
    elif name == "curve_verified_gen2":
        def f(o):
            g = o["curves"]["primary|verified"][2]
            g["sealed_accepted_correct"] = round(g["sealed_accepted_correct"] - 0.2, 6)
        rw(d, "E413-M_RUN_REPORT.json", f)
    elif name == "champion_claimed_gen1":
        rw(d, "E413-M_RUN_REPORT.json",
           lambda o: o["curves"]["primary|claimed"][1].update(champion="majority|random|30|60"))
    elif name == "poison_claim_score":
        def f(o):
            for r in o["records"]:
                p = r["payload"]
                if p.get("type") == "claim" and p.get("procedure") == "single|random|10|20":
                    p["score"] = 0.2
        rw(d, "memory/primary-claimed.json", f)
    elif name == "poison_verification_accepted":
        def f(o):
            for r in o["records"]:
                p = r["payload"]
                if p.get("type") == "verification" and p.get("procedure") == "single|random|10|20":
                    p["accepted"] = True
        rw(d, "memory/primary-verified.json", f)
    elif name == "probe_ok":
        rw(d, "E413-M_PROBES_primary_verified.json", lambda o: o.update(all_pass=False))
    elif name == "prereg_salt":
        rw(d, "E413-M_PREREGISTRATION.json",
           lambda o: o["salt_commitment_sha256"].update(primary="0" * 64))
    elif name == "salt_revealed":
        rw(d, "E413-M_SALT_REVEALED.json", lambda o: o["salts"].update(primary="f" * 64))
    elif name == "memory_row_payload":
        def f(o):
            o["records"][0]["payload"]["score"] = 0.999
        rw(d, "memory/primary-verified.json", f)
    elif name == "headline_primary":
        rw(d, "E413-M_MANIFEST.json",
           lambda o: o["headline"].update(primary_verified=[0.0, 0.0, 0.0]))
    elif name == "checkpoint_hash":
        rw(d, "E413-M_RUN_REPORT.json",
           lambda o: o["checkpoints"][1].update(hash="0" * 64))
    else:
        raise ValueError(name)


def main() -> int:
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    rows = []
    for name in MUTATIONS:
        d = WORK / name
        shutil.copytree(B, d)
        apply(d, name)
        resign(d)
        rv = subprocess.run([sys.executable, "-I", str(d / "verify_e413m_offline.py"), str(d)],
                            capture_output=True, text=True)
        failed = [ln for ln in rv.stdout.splitlines() if ln.startswith("FAIL")]
        rows.append({"mutation": name, "rejected": rv.returncode != 0,
                     "failed_checks": [ln.split()[1] for ln in failed][:4],
                     "tail": rv.stdout.strip().splitlines()[-1] if rv.stdout.strip() else ""})
        print(f'{"REJECTED" if rv.returncode else "ACCEPTED"}  {name}  {rows[-1]["failed_checks"]}')
    out = {"schema": "cain42.e413m.tamper.v1", "evolution": "E413-M",
           "count": len(rows), "rejected": sum(1 for r in rows if r["rejected"]),
           "all_rejected": all(r["rejected"] for r in rows), "rows": rows}
    (A / "E413-M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
