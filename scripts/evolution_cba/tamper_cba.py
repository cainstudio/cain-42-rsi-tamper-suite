#!/usr/bin/env python3
"""CBA tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/cba"
B = A / "bundle"
PRIV = Path("/root/.cain-cba/cba_signing_key.pem")
VER = "verify_cba_offline.py"
EX = {"CBA_MANIFEST.json", "CBA_SIGNED_BODY.json", "CBA_VERIFICATION_RESULTS.json",
      "CBA_TAMPER_RESULTS.json", "CBA_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "CBA_OMEGA_SEAL.json", "CBA_PUBKEY.pem"}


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
    (d / "CBA_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("CBA_RUN_REPORT.json",
                lambda r: r.update({"verdict": "CONFIRMATION_ALLOCATION_SUPPORTED" if r["verdict"] != "CONFIRMATION_ALLOCATION_SUPPORTED" else "NOT_SUPPORTED"})),
    "h1": ("CBA_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_spreading_inflates_the_claim"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_spreading_inflates_the_claim"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "h2": ("CBA_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_concentration_is_honest"].update({"ok": True, "verdict": "SUPPORTED"})),
    "top8_over": ("CBA_RUN_REPORT.json",
                  lambda r: r["measures"]["salt1"]["TOP8"].update({"overclaim_mean": 0.01})),
    "top1_true": ("CBA_RUN_REPORT.json",
                  lambda r: r["measures"]["salt2"]["TOP1"].update({"true_mean": 0.99})),
    "near_oracle": ("CBA_RUN_REPORT.json",
                    lambda r: r["measures"]["salt1"]["TOP2"].update({"near_oracle_rate": 1.0})),
    "world": ("CBA_WORLDS.json", lambda r: r["salt1"]["TOP1"][0].update({"promoted": 0})),
    "memory_count": ("CBA_RUN_REPORT.json",
                     lambda r: r["memory"]["salt1"]["TOP1"].update(
                         {"entries": r["memory"]["salt1"]["TOP1"]["entries"] + 1})),
    "memory_value": ("CBA_MEMORY.json",
                     lambda r: r["salt1"]["TOP1"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("CBA_MEMORY.json",
                    lambda r: r["salt2"]["TOP8"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
}


def main():
    k = load_key()
    results = []
    for name, (fname, fn) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            p = d / fname
            obj = json.loads(p.read_text())
            fn(obj)
            p.write_text(json.dumps(obj, indent=1))
            resign(d, k)
            r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
            results.append({"mutation": name, "rejected": r.returncode != 0,
                            "tail": (r.stdout.strip().splitlines() or [""])[-1][:120]})
    good = sum(x["rejected"] for x in results)
    (A / "CBA_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.cba.tamper.v1", "count": len(results), "rejected": good, "results": results}, indent=1))
    print(json.dumps({"rejected": good, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
