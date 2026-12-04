#!/usr/bin/env python3
"""Mutate the E364 bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e364"
B = A / "bundle"
VER = "verify_e364_offline.py"
EX = {"E364_MANIFEST.json", "E364_SIGNED_BODY.json", "E364_TAMPER_RESULTS.json",
      "E364_VERIFICATION_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "E364_OMEGA_SEAL.json"}


def sha(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def resign(d: Path):
    """Re-sign a mutated manifest so the only defence tested is semantic recomputation."""
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path("/root/.cain-e364") / "e364_signing_key.pem").read_bytes(),
                                           password=None)
    m = json.loads((d / "E364_MANIFEST.json").read_text())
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
    (d / "E364_MANIFEST.json").write_text(json.dumps(m, indent=1))


def run(d):
    return subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)


def main():
    muts = []

    def add(name, fn, target="E364_RUN_REPORT.json"):
        muts.append((name, fn, target))

    add("verdict -> NOT_SUPPORTED", lambda r: r.__setitem__("verdict", "NOT_SUPPORTED"))
    add("one arm bound changed", lambda r: r["instances"][0]["arms"]["SECRET_PER_CYCLE"].__setitem__("timing_bound", 99))
    add("one arm worst changed", lambda r: r["instances"][1]["arms"]["PUBLIC_FIXED"].__setitem__("timing_worst", 3))
    add("one pre_mean changed", lambda r: r["instances"][2]["arms"]["SECRET_FIXED"].__setitem__("pre_mean", 0.0))
    add("one cost ratio changed", lambda r: r["instances"][3]["arms"]["IID"].__setitem__("cost_ratio", 0.99))
    add("certificate size changed", lambda r: r["instances"][4].__setitem__("m", r["instances"][4]["m"] + 1))
    add("cycle L changed", lambda r: r["instances"][5].__setitem__("L", 7))
    add("R changed", lambda r: r["instances"][6].__setitem__("R", r["instances"][6]["R"] - 1))
    add("iid tail changed", lambda r: r["instances"][7]["arms"]["IID"].__setitem__("iid_p_gt_2L", 0.5))
    add("max_by_t changed", lambda r: r["instances"][8]["arms"]["ROTATED_FIXED"]["max_by_t"].__setitem__(0, 99))
    add("H2 verdict changed", lambda r: r["hypotheses"]["H2_randomised_per_cycle_doubles"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H6 verdict changed", lambda r: r["hypotheses"]["H6_replication"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("H8 verdict changed", lambda r: r["hypotheses"]["H8_dev_selection"].__setitem__("verdict", "NOT_SUPPORTED"))
    add("selection changed", lambda r: r["selection"].__setitem__("selected", "PUBLIC_FIXED"))
    add("selection candidate changed", lambda r: r["selection"]["candidates"][0].__setitem__("mean_timing_worst", 1.0))
    add("dev instance changed", lambda r: r["dev_instances"][0]["arms"]["SECRET_FIXED"].__setitem__("timing_worst", 1.0))
    add("chain hash changed", lambda r: r["chain"][0].__setitem__("hash", "0" * 64))
    add("summary fixed count changed", lambda r: r["summaries"]["all"].__setitem__("fixed_bound_exact", 23))
    add("summary secrecy gain changed", lambda r: r["summaries"]["all"].__setitem__("secrecy_gain", 23))
    add("replication verdict changed", lambda r: r.__setitem__("replication_verdict", "NOT_SUPPORTED"))
    add("v1 verdict -> SUPPORTED", lambda r: r.__setitem__("verdict", "SCHEDULE_TIMING_LAW_SUPPORTED"),
        "E364_RUN_REPORT.v1.json")
    add("v1 replication H2 -> SUPPORTED",
        lambda r: r["replication_hypotheses"]["H2_randomised_per_cycle_doubles"].__setitem__("verdict", "SUPPORTED"),
        "E364_RUN_REPORT.v1.json")
    add("D1 removed", lambda d: d.__setitem__("deviations", []), "E364_DEVIATIONS.json")
    add("salt revealed changed", lambda s: s.__setitem__("primary", "00" * 32), "E364_SALT_REVEALED.json")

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
    # an extra file the signed manifest does not list (added after signing, so the manifest is untouched)
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        resign(d)
        (d / "INJECTED.md").write_text("fabricated evidence\n")
        r = run(d)
        results.append({"mutation": "extra unlisted file", "target": "*", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    # a re-signed semantic mutation of the manifest headline
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        m = json.loads((d / "E364_MANIFEST.json").read_text())
        m["headline"]["verdict"] = "NOT_SUPPORTED"
        (d / "E364_MANIFEST.json").write_text(json.dumps(m, indent=1))
        r = run(d)
        results.append({"mutation": "signed headline changed", "target": "manifest", "rejected": r.returncode != 0,
                        "output": (r.stdout + r.stderr).strip()[-200:]})
    out = {"schema": "cain42.e364.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (A / "E364_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
