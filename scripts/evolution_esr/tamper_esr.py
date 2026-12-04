#!/usr/bin/env python3
"""ESR tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/esr"
B = A / "bundle"
PRIV = Path("/root/.cain-esr/esr_signing_key.pem")
VER = "verify_esr_offline.py"
EX = {"ESR_MANIFEST.json", "ESR_SIGNED_BODY.json", "ESR_VERIFICATION_RESULTS.json",
      "ESR_TAMPER_RESULTS.json", "ESR_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "ESR_OMEGA_SEAL.json", "ESR_PUBKEY.pem"}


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
    (d / "ESR_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("ESR_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "ESCROW_LIFECYCLE_SUPPORTED"})),
    "h1": ("ESR_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_a_single_exam_stays_biased"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_a_single_exam_stays_biased"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "h5": ("ESR_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H5_stopping_beats_reusing"].update({"ok": False, "verdict": "NOT_SUPPORTED"})),
    "rotate_over11": ("ESR_RUN_REPORT.json",
                      lambda r: r["measures"]["salt1"]["ROTATE"][-1].update({"overclaim_gen11": 0.01})),
    "accum_true11": ("ESR_RUN_REPORT.json",
                     lambda r: r["measures"]["salt2"]["ACCUMULATE"][-1].update({"true_gen11": 0.99})),
    "reuse_jump": ("ESR_RUN_REPORT.json",
                   lambda r: r["measures"]["salt1"]["CONFIRM_REUSE"][-1].update({"overclaim_8_11": 0.01})),
    "gen_overclaim": ("ESR_RUN_REPORT.json",
                      lambda r: r["measures"]["salt1"]["REUSE"][3].update({"overclaim_mean": 0.0})),
    "memory_count": ("ESR_RUN_REPORT.json",
                     lambda r: r["memory"]["salt1"]["REUSE"].update(
                         {"entries": r["memory"]["salt1"]["REUSE"]["entries"] + 1})),
    "world_promotion": ("ESR_WORLDS.json",
                        lambda r: r["salt1"]["arms"]["ROTATE"][0][0].update({"promoted": 0})),
    "partition": ("ESR_PARTITION.json",
                  lambda r: r["salt1"][0]["select_blocks"][0].__setitem__(0, 1)),
    "memory_value": ("ESR_MEMORY.json",
                     lambda r: r["salt1"]["REUSE"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("ESR_MEMORY.json",
                    lambda r: r["salt2"]["ROTATE"][7].update({"hash": "0" * 64})),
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
    (A / "ESR_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.esr.tamper.v1", "count": len(results), "rejected": good, "results": results}, indent=1))
    print(json.dumps({"rejected": good, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
