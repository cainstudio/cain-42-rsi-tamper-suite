#!/usr/bin/env python3
"""Run the E420-M tamper suite: every mutation must be rejected by the standalone verifier."""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e420m"
B = A / "bundle"
TMP = Path("/tmp/e420m-tamper")
PRIV = Path("/root/.cain-e420m/e420m_signing_key.pem")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(hs):
    l = sorted(hs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0]


def resign(b: Path):
    k = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    man = json.loads((b / "E420M_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(p for p in b.rglob("*") if p.is_file() and p.name not in
                   ("E420M_MANIFEST.json", "MANIFEST.json", "MERKLE_ROOT.txt", "E420M_PUBKEY.pem")
                   and "__pycache__" not in p.parts)
    man["files"] = {str(p.relative_to(b)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle([sha(p.read_bytes()) for p in files])
    (b / "E420M_MANIFEST.json").write_text(json.dumps({**man, "signature": k.sign(canon(man)).hex()}, indent=1))
    (b / "MANIFEST.json").write_text((b / "E420M_MANIFEST.json").read_text())
    (b / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def edit(path: Path, fn):
    d = json.loads(path.read_text())
    fn(d)
    path.write_text(json.dumps(d, indent=1))


def cases():
    def flip_rate(d):
        d["arms"]["primary"]["DIVERSE_MEMORY"]["sealed"]["gen2"]["rate"] = 0.0
        d["arms"]["primary"]["DIVERSE_SILOED"]["sealed"]["gen2"]["rate"] = 1.0
    return [
        ("sealed-row", "E420M_SEALED.json", lambda d: d[0].__setitem__("solved", not d[0]["solved"])),
        ("reported-rate", "E420M_RUN_REPORT.json", flip_rate),
        ("hypothesis-flip", "E420M_RUN_REPORT.json",
         lambda d: d["hypotheses"]["H1_memory_is_necessary_for_specialists"].__setitem__("verdict", "NOT_SUPPORTED")),
        ("verdict-flip", "E420M_RUN_REPORT.json", lambda d: d.__setitem__("verdict", "NOT_SUPPORTED")),
        ("salt-commitment", "SALTS.json", lambda d: d["commitments"].__setitem__(0, "0" * 64)),
        ("memory-behaviour", "E420M_MEMORY_EXPORT.json",
         lambda d: _first_admission(d)["value"].__setitem__("claimed_beh", [999] * 6)),
        ("memory-signature", "E420M_MEMORY_EXPORT.json", _flip_sig),
        ("solo-rate", "E420M_RUN_REPORT.json",
         lambda d: d["arms"]["primary"]["SOLO"]["sealed"]["gen3"].__setitem__("rate", 1.0)),
    ]


def _first_admission(d):
    for dbs in d.values():
        for rows in dbs.values():
            for e in rows:
                if e["kind"] == "admission" and "claimed_beh" in e["value"]:
                    return e
    raise RuntimeError("no admission")


def _flip_sig(d):
    e = _first_admission(d)
    s = e["sig"]
    e["sig"] = ("0" if s[0] != "0" else "1") + s[1:]


def main():
    if TMP.exists():
        shutil.rmtree(TMP)
    TMP.mkdir(parents=True)
    results = []
    for name, fname, fn in cases():
        dst = TMP / name
        shutil.copytree(B, dst)
        edit(dst / fname, fn)
        resign(dst)
        rv = subprocess.run([sys.executable, "-I", str(dst / "verify_e420m_offline.py"), str(dst)],
                            capture_output=True, text=True)
        rejected = rv.returncode != 0
        results.append({"case": name, "file": fname, "rejected": rejected,
                        "last": (rv.stdout.strip().splitlines() or [""])[-1]})
    # an unmodified copy must pass
    dst = TMP / "clean"
    shutil.copytree(B, dst)
    rv = subprocess.run([sys.executable, "-I", str(dst / "verify_e420m_offline.py"), str(dst)],
                        capture_output=True, text=True)
    clean_ok = rv.returncode == 0
    out = {"schema": "cain42.e420m.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "clean_copy_passes": clean_ok,
           "results": results}
    (A / "E420M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    for r in results:
        print(("REJECTED " if r["rejected"] else "ACCEPTED!! ") + r["case"])
    print(f"clean copy passes: {clean_ok}")
    print(f"{out['rejected']}/{out['count']} rejected")
    return 0 if (out["rejected"] == out["count"] and clean_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
