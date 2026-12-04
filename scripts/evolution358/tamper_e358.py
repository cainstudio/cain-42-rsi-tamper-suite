#!/usr/bin/env python3
"""Mutate the E358 bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e358"
B = A / "bundle"
VER = "verify_e358_offline.py"


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def resign(d: Path):
    """Re-sign a mutated manifest so the only defence tested is semantic recomputation."""
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path("/root/.cain-e358") / "e358_signing_key.pem").read_bytes(),
                                           password=None)
    m = json.loads((d / "E358_MANIFEST.json").read_text())
    m.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in
                   {"E358_MANIFEST.json", "E358_SIGNED_BODY.json", "E358_VERIFICATION_RESULTS.json",
                    "E358_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
                    "E358_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    leaves = sorted(sha(x.read_bytes()) for x in files)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    m["merkle_root"] = leaves[0] if leaves else sha(b"")
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E358_MANIFEST.json").write_text(json.dumps(m, indent=1))


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)


def main():
    data = json.loads((B / "E358_RUN_REPORT.json").read_text())
    muts = []

    def add(name, fn):
        muts.append((name, fn))

    add("verdict -> NOT_SUPPORTED", lambda r: r.__setitem__("verdict", "NOT_SUPPORTED"))
    add("one latency row changed", lambda r: r["instances"][0]["single_latency"].__setitem__(0, 2))
    add("certificate size changed", lambda r: r["instances"][1].__setitem__("m", r["instances"][1]["m"] + 1))
    add("R changed", lambda r: r["instances"][2].__setitem__("R", r["instances"][2]["R"] - 1))
    add("cycle changed", lambda r: r["instances"][3].__setitem__("cycle_rounds", 7))
    add("lease probability changed", lambda r: r["instances"][4].__setitem__("lease_prob_at_cycle", 0.1))
    add("hidden mean changed", lambda r: r["instances"][5].__setitem__("hidden_mean_latency", 1.0))
    add("frontier ratio changed", lambda r: r["instances"][6].__setitem__("frontier_ratio_at_8", 0.9))
    add("H1 verdict changed", lambda r: r["hypotheses"]["H1_in_class_round1"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H6 verdict changed", lambda r: r["hypotheses"]["H6_replication"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("chain hash changed", lambda r: r["chain"][0].__setitem__("hash", "0" * 64))
    add("class_sound changed", lambda r: r["instances"][7].__setitem__("class_sound", False))
    add("pair histogram changed", lambda r: r["instances"][8]["pair_hist"].__setitem__(0, 0))
    add("summary mean_m changed", lambda r: r["summaries"]["all"].__setitem__("mean_m", 9.0))
    add("summary guarantee changed", lambda r: r["summaries"]["all"].__setitem__("single_guarantee", 23))
    add("replication verdict changed", lambda r: r.__setitem__("replication_verdict", "NOT_SUPPORTED"))
    add("salt revealed changed", lambda r: None)  # handled separately

    results = []
    for name, fn in muts:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            report = json.loads((d / "E358_RUN_REPORT.json").read_text())
            fn(report)
            (d / "E358_RUN_REPORT.json").write_text(json.dumps(report, indent=1, ensure_ascii=False))
            if name == "salt revealed changed":
                s = json.loads((d / "E358_SALT_REVEALED.json").read_text())
                s["primary"] = "00" * 32
                (d / "E358_SALT_REVEALED.json").write_text(json.dumps(s, indent=1))
            resign(d)
            r = run(d)
            results.append({"mutation": name, "rejected": r.returncode != 0,
                            "output": (r.stdout + r.stderr).strip()[-200:]})
    # semantic re-signed mutation of the manifest headline
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        m = json.loads((d / "E358_MANIFEST.json").read_text())
        m["headline"]["verdict"] = "NOT_SUPPORTED"
        (d / "E358_MANIFEST.json").write_text(json.dumps(m, indent=1))
        r = run(d)
        results.append({"mutation": "signed headline changed", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    out = {"schema": "cain42.e358.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E358_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
