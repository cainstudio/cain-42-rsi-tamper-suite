#!/usr/bin/env python3
"""REG tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/reg"
B = A / "bundle"
PRIV = Path("/root/.cain-reg/reg_signing_key.pem")
VER = "verify_reg_offline.py"
EX = {"REG_MANIFEST.json", "REG_SIGNED_BODY.json", "REG_VERIFICATION_RESULTS.json",
      "REG_TAMPER_RESULTS.json", "REG_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "REG_OMEGA_SEAL.json", "REG_PUBKEY.pem"}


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
    (d / "REG_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("REG_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "DENOMINATOR_REGISTRY_SUPPORTED"})),
    "h2": ("REG_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_registry_restores_the_denominator"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H2_registry_restores_the_denominator"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "summary_fp": ("REG_RUN_REPORT.json",
                   lambda r: r["summary"]["salt1"]["registered"].update({"false_promotion": 0.0})),
    "summary_error": ("REG_RUN_REPORT.json",
                      lambda r: r["summary"]["salt2"]["reported"].update({"mean_error": 0.01})),
    "row_promoted": ("REG_ROWS.json",
                     lambda r: r["salt1"]["registered"][3].update({"promoted": 0, "real": False})),
    "row_declared": ("REG_ROWS.json",
                     lambda r: r["salt2"]["reported"][5].update({"declared": not r["salt2"]["reported"][5]["declared"]})),
    "row_estimate": ("REG_ROWS.json",
                     lambda r: list(r["salt1"]["registered"][6]["estimates"].keys()) and
                     r["salt1"]["registered"][6]["estimates"].update(
                         {list(r["salt1"]["registered"][6]["estimates"])[0]: 0.99})),
    "row_registry_n": ("REG_ROWS.json",
                       lambda r: r["salt1"]["registered"][2]["registry"][0].update({"n": 10})),
    "row_result": ("REG_ROWS.json",
                   lambda r: r["salt2"]["registered_audit"][4]["results"][0].update({"successes": 24})),
    "row_drop": ("REG_ROWS.json", lambda r: r["salt1"]["posthoc"].pop()),
    "memory_registry_n": ("REG_MEMORY.json",
                          lambda r: r["salt1"]["registered"][0]["value"]["registry"][0].update({"n": 10})),
    "memory_result": ("REG_MEMORY.json",
                      lambda r: r["salt2"]["reported"][3]["value"]["results"][0].update({"successes": 24})),
    "memory_hash": ("REG_MEMORY.json", lambda r: r["salt1"]["registered"][5].update({"hash": "0" * 64})),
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
    (A / "REG_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.reg.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
