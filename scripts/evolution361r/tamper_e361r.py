#!/usr/bin/env python3
"""Mutate the E361-R bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e361r"
B = A / "bundle"
VER = "verify_e361_offline.py"


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path("/root/.cain-e361") / "e361r_signing_key.pem").read_bytes(),
                                           password=None)
    m = json.loads((d / "E361_MANIFEST.json").read_text())
    m.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in
                   {"E361_MANIFEST.json", "E361_SIGNED_BODY.json", "E361_VERIFICATION_RESULTS.json",
                    "E361R_VERIFICATION_RESULTS.json", "E361_TAMPER_RESULTS.json", "MANIFEST.json",
                    "MERKLE_ROOT.txt", "PUBLICATION.json", "E361_OMEGA_SEAL.json"}
                   and "__pycache__" not in x.parts)
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    leaves = sorted(sha(x.read_bytes()) for x in files)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    m["merkle_root"] = leaves[0] if leaves else sha(b"")
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E361_MANIFEST.json").write_text(json.dumps(m, indent=1))


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)


def main():
    data = json.loads((B / "E361_RUN_REPORT.json").read_text())
    eps = data["episodes"]
    muts = []

    def add(name, fn):
        muts.append((name, fn))

    add("verdict -> NOT_SUPPORTED", lambda r: r.__setitem__("verdict", "NOT_SUPPORTED"))
    add("FORCE false_accept flipped", lambda r: r["episodes"][1]["policies"]["FORCE"].__setitem__("false_accept", False))
    add("TARGETED accepted -> false", lambda r: r["episodes"][0]["policies"]["TARGETED_CERT"].__setitem__("accepted", False))
    add("detection round +1", lambda r: r["episodes"][1].__setitem__("detection_round", r["episodes"][1]["detection_round"] + 1))
    add("detected rows drop one", lambda r: r["episodes"][2].__setitem__("detected_rows", r["episodes"][2]["detected_rows"][:-1]))
    add("label bit flipped", lambda r: r["episodes"][3]["labels"].__setitem__(next(iter(r["episodes"][3]["labels"])), 1 - next(iter(r["episodes"][3]["labels"].values()))))
    add("f_in_class flipped", lambda r: r["episodes"][4].__setitem__("f_in_class", True))
    add("H4 verdict -> NOT_SUPPORTED", lambda r: r["hypotheses"]["H4_certificate_gated_recovery"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H6 verdict -> NOT_SUPPORTED", lambda r: r["hypotheses"]["H6_replication"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("chain hash changed", lambda r: r["chain"][0].__setitem__("hash", "0" * 64))
    add("summary targeted false accept", lambda r: r["summaries"]["all"]["false_accept"].__setitem__("TARGETED_CERT", 5))
    add("used rows drop one", lambda r: r["episodes"][5]["policies"]["FORCE"].__setitem__("used_rows", r["episodes"][5]["policies"]["FORCE"]["used_rows"][:-1]))
    def flip_tried(r):
        p = r["episodes"][6]["policies"]["TARGETED_CERT"]
        if p.get("tried"):
            p["tried"][0]["audit_pass"] = not p["tried"][0]["audit_pass"]
    add("certificate audit pass flipped", flip_tried)
    add("replication verdict changed", lambda r: r.__setitem__("replication_verdict", "NOT_SUPPORTED"))
    add("KEEP_OLD mask changed", lambda r: r["episodes"][7]["policies"]["KEEP_OLD"].__setitem__("accepted_mask", "0" * 64))
    add("audit rows changed", lambda r: r["episodes"][8].__setitem__("audit_rows", []))
    add("salt revealed changed", lambda r: None)

    results = []
    for name, fn in muts:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            report = json.loads((d / "E361_RUN_REPORT.json").read_text())
            fn(report)
            (d / "E361_RUN_REPORT.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
            if name == "salt revealed changed":
                s = json.loads((d / "E361_SALT_REVEALED.json").read_text())
                s["primary"] = "00" * 32
                (d / "E361_SALT_REVEALED.json").write_text(json.dumps(s, indent=1))
            resign(d)
            r = run(d)
            results.append({"mutation": name, "rejected": r.returncode != 0,
                            "output": (r.stdout + r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        m = json.loads((d / "E361_MANIFEST.json").read_text())
        m["headline"]["verdict"] = "NOT_SUPPORTED"
        (d / "E361_MANIFEST.json").write_text(json.dumps(m, indent=1))
        r = run(d)
        results.append({"mutation": "signed headline changed", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    out = {"schema": "cain42.e361r.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E361R_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"],
                      "accepted": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
