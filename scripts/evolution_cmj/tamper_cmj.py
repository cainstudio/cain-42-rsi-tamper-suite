#!/usr/bin/env python3
"""CMJ tamper suite: semantic mutations, re-signed where an attacker could re-sign.

A verifier that only checks the manifest would pass a re-signed lie. Every case
here mutates the *content* and re-signs the manifest with the study key, so the
only way to reject it is to recompute the result.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/cmj"
B = A / "bundle"
KEY = Path("/root/.cain-cmj/cmj_signing_key.pem")
EX = {"CMJ_MANIFEST.json", "CMJ_SIGNED_BODY.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "CMJ_OMEGA_SEAL.json", "CMJ_VERIFICATION_RESULTS.json",
      "CMJ_TAMPER_RESULTS.json", "CMJ_PUBKEY.pem"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    man = json.loads((d / "CMJ_MANIFEST.json").read_text())
    man.pop("signature", None)
    fs = sorted(p for p in d.rglob("*") if p.is_file()
                and str(p.relative_to(d)) not in EX and "__pycache__" not in p.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    (d / "CMJ_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "CMJ_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def mutate(d: Path, kind: str):
    rep = json.loads((d / "CMJ_RUN_REPORT.json").read_text())
    if kind == "verdict":
        rep["verdict"] = "COLONY_MERGE_JOIN_SUPPORTED" if rep["verdict"] != "COLONY_MERGE_JOIN_SUPPORTED" else "NOT_SUPPORTED"
    elif kind == "solved":
        rep["salts"]["salt1"]["results"]["JOIN"]["solved"] = 31
    elif kind == "salt":
        rep["salts"]["salt2"]["salt"] = "00" * 32
    elif kind == "task":
        rep["salts"]["salt1"]["tasks"][0]["ops"][0] = (rep["salts"]["salt1"]["tasks"][0]["ops"][0] + 1) % 6
    elif kind == "row":
        rep["salts"]["salt1"]["colonies"]["A"]["rows"][0]["ops"] = [0, 0, 0, 0]
    elif kind == "order":
        rep["salts"]["salt1"]["orders"]["JOIN"]["distinct"] = 2
    elif kind == "hyp":
        rep["hypotheses"]["H4"]["verdict"] = "NOT_SUPPORTED"
    elif kind == "headline":
        rep["headline"]["join_records"][0] = 33
    elif kind == "conflict":
        rep["salts"]["salt1"]["conflict"]["JOIN"] = 0
    else:
        raise SystemExit("unknown " + kind)
    (d / "CMJ_RUN_REPORT.json").write_text(json.dumps(rep, indent=1))


def main():
    if not B.exists():
        raise SystemExit("no bundle; run finalize_cmj.py first")
    out = []
    tmp = Path(tempfile.mkdtemp(prefix="cmj-tamper-"))
    clean = tmp / "clean"
    shutil.copytree(B, clean)
    rv = subprocess.run([sys.executable, "-I", str(clean / "verify_cmj_offline.py"), str(clean)],
                        capture_output=True, text=True)
    clean_ok = rv.returncode == 0
    for kind in ("verdict", "solved", "salt", "task", "row", "order", "hyp", "headline", "conflict"):
        d = tmp / kind
        shutil.copytree(B, d)
        mutate(d, kind)
        resign(d)
        r = subprocess.run([sys.executable, "-I", str(d / "verify_cmj_offline.py"), str(d)],
                           capture_output=True, text=True)
        out.append({"case": kind, "rejected": r.returncode != 0,
                    "tail": (r.stdout + r.stderr).strip()[-160:]})
    shutil.rmtree(tmp, ignore_errors=True)
    res = {"schema": "cain42.cmj.tamper.v1", "count": len(out),
           "rejected": sum(1 for x in out if x["rejected"]),
           "clean_copy_passes": clean_ok, "cases": out}
    (A / "CMJ_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"],
                      "clean": clean_ok,
                      "failed_cases": [x["case"] for x in out if not x["rejected"]]}, indent=1))
    return 0 if res["rejected"] == res["count"] and clean_ok else 1


if __name__ == "__main__":
    sys.exit(main())
