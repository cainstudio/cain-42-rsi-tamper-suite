#!/usr/bin/env python3
"""Mutate the E369 bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e369"
B = A / "bundle"
VER = "verify_e369_offline.py"
EX = {"E369_MANIFEST.json", "E369_SIGNED_BODY.json", "E369_TAMPER_RESULTS.json",
      "E369_VERIFICATION_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E369_OMEGA_SEAL.json"}


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def resign(d: Path):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path("/root/.cain-e369") / "e369_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "E369_MANIFEST.json").read_text())
    m.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts and not x.name.endswith(("-wal", "-shm")))
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    leaves = sorted(sha(x.read_bytes()) for x in files)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    m["merkle_root"] = leaves[0] if leaves else sha(b"")
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E369_MANIFEST.json").write_text(json.dumps(m, indent=1))


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)


def main():
    muts = []

    def add(name, fn, target="E369_RUN_REPORT.json"):
        muts.append((name, fn, target))

    add("verdict -> NOT_SUPPORTED", lambda r: r.__setitem__("verdict", "NOT_SUPPORTED"))
    add("flat bound changed", lambda r: r["instances"][0]["arms"]["FLAT"].__setitem__("bound", 9))
    add("adapt bound changed", lambda r: r["instances"][1]["arms"]["ADAPT_2X"].__setitem__("bound", 1))
    add("burst bound changed", lambda r: r["instances"][2]["arms"]["BURST_SAME_K"].__setitem__("bound", 9))
    add("round size changed", lambda r: r["instances"][3]["arms"]["FLAT"]["round_sizes"].__setitem__(0, 0))
    add("cost changed", lambda r: r["instances"][4]["arms"]["ADAPT_2X"].__setitem__("cost", 1.0))
    add("flat_at_cost changed", lambda r: r["instances"][5]["arms"]["ADAPT_2X"].__setitem__("flat_at_cost", 1))
    add("mean_by_t changed", lambda r: r["instances"][6]["arms"]["RANDOM_K"]["mean_by_t"].__setitem__(0, 99))
    add("K_fast changed", lambda r: r["instances"][7]["arms"]["ADAPT_2X"]["schedule"].__setitem__("K_fast", 99))
    add("K0 changed", lambda r: r["instances"][8].__setitem__("K0", 7))
    add("horizon changed", lambda r: r["instances"][9].__setitem__("horizon", 47))
    add("R changed", lambda r: r["instances"][10].__setitem__("R", r["instances"][10]["R"] - 1))
    add("H2 verdict changed", lambda r: r["hypotheses"]["H2_adaptive_doubles_the_bound"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H6 verdict changed", lambda r: r["hypotheses"]["H6_replication"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H8 verdict changed", lambda r: r["hypotheses"]["H8_dev_selection"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("selection changed", lambda r: r["selection"].__setitem__("selected", "ADAPT_2X"))
    add("dev instance changed", lambda r: r["dev_instances"][0]["arms"]["FLAT"].__setitem__("bound", 99))
    add("chain hash changed", lambda r: r["chain"][0].__setitem__("hash", "0" * 64))
    add("summary flat count changed", lambda r: r["summaries"]["all"].__setitem__("flat_exact", 23))
    add("summary adapt count changed", lambda r: r["summaries"]["all"].__setitem__("adapt_double", 23))
    add("replication verdict changed", lambda r: r.__setitem__("replication_verdict", "NOT_SUPPORTED"))
    add("v1 bounds changed", lambda r: r["summaries"]["all"]["bound"].__setitem__("FLAT", 9.0), "E369_RUN_REPORT.v1.json")
    add("D1 removed", lambda d: d.__setitem__("deviations", []), "E369_DEVIATIONS.json")
    add("salt changed", lambda s: s.__setitem__("primary", "00" * 32), "E369_SALT_REVEALED.json")

    results = []
    for name, fn, target in muts:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            obj = json.loads((d / target).read_text())
            fn(obj)
            (d / target).write_text(json.dumps(obj, indent=1, ensure_ascii=False))
            resign(d)
            r = run(d)
            results.append({"mutation": name, "target": target, "rejected": r.returncode != 0,
                            "output": (r.stdout + r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        resign(d)
        (d / "INJECTED.md").write_text("fabricated evidence\n")
        r = run(d)
        results.append({"mutation": "extra unlisted file", "target": "*", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        m = json.loads((d / "E369_MANIFEST.json").read_text())
        m["headline"]["verdict"] = "NOT_SUPPORTED"
        (d / "E369_MANIFEST.json").write_text(json.dumps(m, indent=1))
        r = run(d)
        results.append({"mutation": "signed headline changed", "target": "manifest", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    out = {"schema": "cain42.e369.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E369_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
