#!/usr/bin/env python3
"""Mutate the E363-L bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e363l"
B = A / "bundle"
VER = "verify_e363l_offline.py"


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path("/root/.cain-e363l") / "e363l_signing_key.pem").read_bytes(),
                                           password=None)
    m = json.loads((d / "E363L_MANIFEST.json").read_text())
    m.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in
                   {"E363L_MANIFEST.json", "E363L_SIGNED_BODY.json", "E363L_VERIFICATION_RESULTS.json",
                    "E363L_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
                    "E363L_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    leaves = sorted(sha(x.read_bytes()) for x in files)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    m["merkle_root"] = leaves[0] if leaves else sha(b"")
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E363L_MANIFEST.json").write_text(json.dumps(m, indent=1))


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)


def main():
    muts = [
        ("verdict -> NOT_SUPPORTED", lambda r: r.__setitem__("verdict", "NOT_SUPPORTED")),
        ("PERMANENT wrong uses", lambda r: r["episodes"][0]["policies"]["PERMANENT"].__setitem__("wrong_uses", 49)),
        ("ROTATE detection use", lambda r: r["episodes"][1]["policies"]["ROTATE_32"].__setitem__("detection_use", 11)),
        ("ROTATE wrong uses", lambda r: r["episodes"][2]["policies"]["ROTATE_32"].__setitem__("wrong_uses", 0)),
        ("ROTATE labels", lambda r: r["episodes"][3]["policies"]["ROTATE_32"].__setitem__("labels", 1)),
        ("H3 verdict", lambda r: r["hypotheses"]["H3_rotating_lease_bound"].__setitem__("verdict", "NOT_SUPPORTED")),
        ("H6 verdict", lambda r: r["hypotheses"]["H6_replication"].__setitem__("verdict", "NOT_SUPPORTED")),
        ("chain hash", lambda r: r["chain"][0].__setitem__("hash", "0" * 64)),
        ("summary permanent", lambda r: r["summaries"]["all"]["wrong_uses_mean"].__setitem__("PERMANENT", 0)),
        ("SAMPLE detection", lambda r: r["episodes"][4]["policies"]["SAMPLE_32"].__setitem__("detection_use", 12)),
        ("exceptions changed", lambda r: r["episodes"][5]["policies"]["ROTATE_32"].__setitem__("exceptions", [])),
        ("final correct flipped", lambda r: r["episodes"][6]["policies"]["ROTATE_32"].__setitem__("final_correct", False)),
        ("replication verdict", lambda r: r.__setitem__("replication_verdict", "NOT_SUPPORTED")),
        ("f1 mask changed", lambda r: r["episodes"][7].__setitem__("f1_mask", "0" * 64)),
        ("lease perm changed", lambda r: r["episodes"][8]["lease_perm"].__setitem__(0, 255)),
        ("salt revealed changed", lambda r: None),
    ]
    results = []
    for name, fn in muts:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            rep = json.loads((d / "E363L_RUN_REPORT.json").read_text())
            fn(rep)
            (d / "E363L_RUN_REPORT.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False))
            if name == "salt revealed changed":
                s = json.loads((d / "E363L_SALT_REVEALED.json").read_text())
                s["primary"] = "00" * 32
                (d / "E363L_SALT_REVEALED.json").write_text(json.dumps(s, indent=1))
            resign(d)
            r = run(d)
            results.append({"mutation": name, "rejected": r.returncode != 0,
                            "output": (r.stdout + r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        m = json.loads((d / "E363L_MANIFEST.json").read_text())
        m["headline"]["verdict"] = "NOT_SUPPORTED"
        (d / "E363L_MANIFEST.json").write_text(json.dumps(m, indent=1))
        r = run(d)
        results.append({"mutation": "signed headline changed", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    out = {"schema": "cain42.e363l.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E363L_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "accepted": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
