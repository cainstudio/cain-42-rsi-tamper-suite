#!/usr/bin/env python3
"""PRM tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/prm"
B = A / "bundle"
PRIV = Path("/root/.cain-prm/prm_signing_key.pem")
VER = "verify_prm_offline.py"
EX = {"PRM_MANIFEST.json", "PRM_SIGNED_BODY.json", "PRM_VERIFICATION_RESULTS.json",
      "PRM_TAMPER_RESULTS.json", "PRM_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "PRM_OMEGA_SEAL.json", "PRM_PUBKEY.pem"}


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


def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)


def resign(d, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "PRM_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("PRM_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "PROVENANCE_MARKET_SUPPORTED"})),
    "h1": ("PRM_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_verified_work_buys_voice"].update({"verdict": "NOT_SUPPORTED"})),
    "h2": ("PRM_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_unverified_work_collapses"].update({"verdict": "NOT_SUPPORTED"})),
    "threshold_work": ("PRM_RUN_REPORT.json",
                       lambda r: r["measurements"]["salt1"]["K4"]["VERIFIED_WORK"].update({"threshold_median": 24.0})),
    "threshold_root": ("PRM_RUN_REPORT.json",
                       lambda r: r["measurements"]["salt2"]["K1"]["ROOT"].update({"threshold_median": 2.0})),
    "bond": ("PRM_RUN_REPORT.json",
             lambda r: r["measurements"]["salt1"]["K2"]["VERIFIED_WORK"]["bond"].update({"1000": 99.0})),
    "capture_pool": ("PRM_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt1"]["K4"]["VERIFIED_WORK"].update({"capture_at_pool": 0.0})),
    "honest_zero": ("PRM_RUN_REPORT.json",
                    lambda r: r["measurements"]["salt2"]["K2"]["ROOT"].update({"truth_at_zero": 0.5})),
    "share": ("PRM_RUN_REPORT.json",
              lambda r: r["measurements"]["salt1"]["K4"]["VERIFIED_WORK"]["share"].update({"sybil_per_root": 9.0})),
    "row": ("PRM_ROWS.json",
            lambda r: r["salt1"]["K2"][3]["thresholds"].update({"VERIFIED_WORK": 1})),
    "row_drop": ("PRM_ROWS.json", lambda r: r["salt2"]["K4"].pop()),
    "memory_value": ("PRM_MEMORY.json", lambda r: r["salt1"]["K2"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("PRM_MEMORY.json", lambda r: r["salt2"]["K4"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
}


def main():
    k = load_key()
    results = []
    items = list(MUT.items())
    # run in batches of six: each fixture re-derives the whole study, and six at a time keeps the host responsive
    for i in range(0, len(items), 6):
        batch, procs = items[i:i + 6], []
        for name, (fname, fn) in batch:
            td = tempfile.mkdtemp(prefix="prmtamper-")
            d = Path(td) / "b"
            shutil.copytree(B, d)
            p = d / fname
            obj = json.loads(p.read_text())
            fn(obj)
            p.write_text(json.dumps(obj, indent=1))
            resign(d, k)
            procs.append((name, td, subprocess.Popen([sys.executable, "-I", str(d / VER), str(d)],
                                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)))
        for name, td, proc in procs:
            out, _ = proc.communicate(timeout=900)
            results.append({"mutation": name, "rejected": proc.returncode != 0,
                            "tail": (out.strip().splitlines() or [""])[-1][:120]})
            shutil.rmtree(td, ignore_errors=True)
        print("batch", i // 6 + 1, "done", flush=True)
    ok = sum(x["rejected"] for x in results)
    (A / "PRM_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.prm.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
