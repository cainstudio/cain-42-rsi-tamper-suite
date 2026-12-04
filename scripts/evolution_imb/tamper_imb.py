#!/usr/bin/env python3
"""MAN tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/imb"
B = A / "bundle"
PRIV = Path("/root/.cain-imb/imb_signing_key.pem")
VER = "verify_imb_offline.py"
EX = {"IMB_MANIFEST.json", "IMB_SIGNED_BODY.json", "IMB_VERIFICATION_RESULTS.json",
      "IMB_TAMPER_RESULTS.json", "IMB_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "IMB_OMEGA_SEAL.json", "IMB_PUBKEY.pem"}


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
    (d / "IMB_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("IMB_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "INPUT_MANIFEST_SUPPORTED"})),
    "h3": ("IMB_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H3_binding_detects_and_refuses_the_forgery"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H3_binding_detects_and_refuses_the_forgery"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "summary_fp": ("IMB_RUN_REPORT.json",
                   lambda r: r["summary"]["salt1"]["bound"].update({"false_promotion": 0.2})),
    "summary_correct": ("IMB_RUN_REPORT.json",
                        lambda r: r["summary"]["salt2"]["n_only"].update({"correct": 0.0})),
    "row_promoted": ("IMB_ROWS.json",
                     lambda r: r["salt1"]["bound"][3].update({"promoted": None, "declared": False, "correct": False})),
    "row_detected": ("IMB_ROWS.json", lambda r: r["salt2"]["bound"][5].update({"detected": True})),
    "row_refused": ("IMB_ROWS.json", lambda r: r["salt1"]["bound_forged"][2].update({"refused": False})),
    "row_manifests": ("IMB_ROWS.json", lambda r: r["salt2"]["bound"][1]["manifests"].pop()),
    "row_drop": ("IMB_ROWS.json", lambda r: r["salt1"]["declared"].pop()),
    "memory_inputs": ("IMB_MEMORY.json",
                      lambda r: next(e for e in r["salt1"]["bound"] if e["kind"] == "manifest")["value"]["manifests"][0]["inputs"].pop()),
    "memory_n": ("IMB_MEMORY.json",
                 lambda r: next(e for e in r["salt2"]["n_only"] if e["kind"] == "manifest")["value"]["manifests"][0].update({"n": 10})),
    "memory_hash": ("IMB_MEMORY.json", lambda r: r["salt1"]["bound"][4].update({"hash": "0" * 64})),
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
    (A / "IMB_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.imb.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
