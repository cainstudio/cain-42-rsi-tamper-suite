#!/usr/bin/env python3
"""ALN tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/aln"
B = A / "bundle"
PRIV = Path("/root/.cain-aln/aln_signing_key.pem")
VER = "verify_aln_offline.py"
EX = {"ALN_MANIFEST.json", "ALN_SIGNED_BODY.json", "ALN_VERIFICATION_RESULTS.json",
      "ALN_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "ALN_OMEGA_SEAL.json", "ALN_PUBKEY.pem"}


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
    (d / "ALN_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("ALN_RUN_REPORT.json",
                lambda r: r.update({"verdict": "ALIGNMENT_TRANSFER_SUPPORTED" if r["verdict"] != "ALIGNMENT_TRANSFER_SUPPORTED" else "NOT_SUPPORTED"})),
    "h1": ("ALN_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_adaptive_beats_cold"].update(
               {"verdict": "SUPPORTED" if r["hypotheses"]["H1_adaptive_beats_cold"].get("verdict") != "SUPPORTED" else "NOT_SUPPORTED"})),
    "adapt_total": ("ALN_RUN_REPORT.json",
                    lambda r: r["measurements"]["salt1"]["ADAPT"].update({"total": 576, "missions": [192, 192, 192]})),
    "oracle": ("ALN_RUN_REPORT.json",
               lambda r: r["measurements"]["salt2"]["ORACLE"].update({"total": 1, "missions": [1, 0, 0]})),
    "row": ("ALN_ROWS.json", lambda r: r["salt1"]["ADAPT"][5].update({"y": not r["salt1"]["ADAPT"][5]["y"]})),
    "row_drop": ("ALN_ROWS.json", lambda r: r["salt1"]["ADAPT"].pop()),
    "memory_head": ("ALN_RUN_REPORT.json",
                    lambda r: r["arms"]["salt1"]["ADAPT"]["phase2"][2]["memory"].update({"head": "0" * 64})),
    "probe": ("ALN_RUN_REPORT.json",
              lambda r: r["arms"]["salt1"]["COLD"]["probe"].update({"chain_and_signatures": False, "all_pass": False})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
    "alignment": ("ALN_RUN_REPORT.json",
                  lambda r: r["arms"]["salt2"]["ADAPT"]["phase2"][0]["alignment"].update(
                      {"sigma": [3, 2, 1, 0] if r["arms"]["salt2"]["ADAPT"]["phase2"][0]["alignment"]["sigma"] != [3, 2, 1, 0] else [0, 1, 2, 3]})),
    "meas_probes": ("ALN_RUN_REPORT.json",
                    lambda r: r["measurements"]["salt1"]["ADAPT"].update({"probes": [0, 0, 0]})),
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
    (A / "ALN_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.aln.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
