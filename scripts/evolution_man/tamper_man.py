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
A = ROOT / "artifacts/man"
B = A / "bundle"
PRIV = Path("/root/.cain-man/man_signing_key.pem")
VER = "verify_man_offline.py"
EX = {"MAN_MANIFEST.json", "MAN_SIGNED_BODY.json", "MAN_VERIFICATION_RESULTS.json",
      "MAN_TAMPER_RESULTS.json", "MAN_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "MAN_OMEGA_SEAL.json", "MAN_PUBKEY.pem"}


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
    (d / "MAN_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("MAN_RUN_REPORT.json",
                lambda r: r.update({"verdict": "TRIAL_MANIFEST_SUPPORTED" if r["verdict"] != "TRIAL_MANIFEST_SUPPORTED" else "NOT_SUPPORTED"})),
    "h3": ("MAN_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H3_gating_helps_but_is_not_coverage"].update(
               {"verdict": "SUPPORTED" if r["hypotheses"]["H3_gating_helps_but_is_not_coverage"]["verdict"] != "SUPPORTED" else "NOT_SUPPORTED"})),
    "summary_fp": ("MAN_RUN_REPORT.json",
                   lambda r: r["summary"]["salt1"]["manifest"].update({"false_promotion": 0.20})),
    "summary_manifested": ("MAN_RUN_REPORT.json",
                           lambda r: r["summary"]["salt2"]["gated50"].update({"mean_manifested": 8.0})),
    "row_promoted": ("MAN_ROWS.json",
                     lambda r: r["salt1"]["manifest"][3].update({"promoted": None, "declared": False, "correct": False})),
    "row_manifests": ("MAN_ROWS.json",
                      lambda r: r["salt2"]["gated50"][2]["manifests"].pop()),
    "row_eligible": ("MAN_ROWS.json", lambda r: r["salt1"]["gated25"][4].update({"eligible": 8})),
    "row_estimate": ("MAN_ROWS.json",
                     lambda r: r["salt1"]["mixed50"][5]["estimates"].update(
                         {list(r["salt1"]["mixed50"][5]["estimates"])[0]: 0.99})),
    "row_drop": ("MAN_ROWS.json", lambda r: r["salt2"]["declared"].pop()),
    "memory_n": ("MAN_MEMORY.json",
                 lambda r: r["salt1"]["manifest"][0]["value"]["manifests"][0].update({"n": 10})),
    "memory_result": ("MAN_MEMORY.json",
                      lambda r: next(e for e in r["salt2"]["forged"] if e["kind"] == "result")["value"]["results"][0].update({"successes": 24})),
    "memory_hash": ("MAN_MEMORY.json", lambda r: r["salt1"]["gated50"][5].update({"hash": "0" * 64})),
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
    (A / "MAN_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.man.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
