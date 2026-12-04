#!/usr/bin/env python3
"""TSE tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/tse"
B = A / "bundle"
PRIV = Path("/root/.cain-tse/tse_signing_key.pem")
VER = "verify_tse_offline.py"
EX = {"TSE_MANIFEST.json", "TSE_SIGNED_BODY.json", "TSE_VERIFICATION_RESULTS.json",
      "TSE_TAMPER_RESULTS.json", "TSE_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "TSE_OMEGA_SEAL.json", "TSE_PUBKEY.pem"}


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
    (d / "TSE_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("TSE_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "TEST_SET_ESCROW_SUPPORTED"})),
    "h1": ("TSE_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_agent_chosen_exam_inflates"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_agent_chosen_exam_inflates"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "true_mean": ("TSE_RUN_REPORT.json",
                  lambda r: r["measures"]["salt1"]["PROPOSER"].update({"true_mean": 0.99})),
    "overclaim": ("TSE_RUN_REPORT.json",
                  lambda r: r["measures"]["salt2"]["ESCROW_CONFIRM"].update({"overclaim_mean": 0.5})),
    "poor_rate": ("TSE_RUN_REPORT.json",
                  lambda r: r["measures"]["salt1"]["ESCROW"].update({"poor_rate": 0.0})),
    "h4_flag": ("TSE_RUN_REPORT.json",
                lambda r: r["hypotheses"]["H4_confirmation_certifies_the_score"].update(
                    {"ok": False, "verdict": "NOT_SUPPORTED"})),
    "memory_count": ("TSE_RUN_REPORT.json",
                     lambda r: r["memory"]["salt1"]["PROPOSER"].update({"entries": r["memory"]["salt1"]["PROPOSER"]["entries"] + 1})),
    "row": ("TSE_ROWS.json",
            lambda r: r["salt1"]["0"]["PROPOSER"]["0"].__setitem__(0, 0)),
    "confirm": ("TSE_CONFIRM.json",
                lambda r: r["salt1"]["0"]["ESCROW_CONFIRM"].__setitem__(
                    next(iter(r["salt1"]["0"]["ESCROW_CONFIRM"])), 0.0)),
    "partition": ("TSE_PARTITION.json",
                  lambda r: r["salt2"]["0"].update({"escrow_commitment": "0" * 64})),
    "memory_value": ("TSE_MEMORY.json",
                     lambda r: r["salt1"]["PROPOSER"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("TSE_MEMORY.json",
                    lambda r: r["salt2"]["ESCROW"][7].update({"hash": "0" * 64})),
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
    ok = sum(x["rejected"] for x in results)
    (A / "TSE_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.tse.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
