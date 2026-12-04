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
A = ROOT / "artifacts/trb"
B = A / "bundle"
PRIV = Path("/root/.cain-trb/trb_signing_key.pem")
VER = "verify_trb_offline.py"
EX = {"TRB_MANIFEST.json", "TRB_SIGNED_BODY.json", "TRB_VERIFICATION_RESULTS.json",
      "TRB_TAMPER_RESULTS.json", "TRB_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "TRB_OMEGA_SEAL.json", "TRB_PUBKEY.pem"}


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
    (d / "TRB_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("TRB_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "TIEBREAK_CAPTURE_SUPPORTED"})),
    "h1": ("TRB_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_deterministic_tiebreak_captured"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_deterministic_tiebreak_captured"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "h3": ("TRB_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H3_fresh_confirmation_resolves_the_tie"].update({"ok": False, "verdict": "NOT_SUPPORTED"})),
    "first_capture": ("TRB_RUN_REPORT.json",
                      lambda r: r["measures"]["salt1"]["FIRST"].update({"capture_rate": 0.0})),
    "confirm_true": ("TRB_RUN_REPORT.json",
                     lambda r: r["measures"]["salt2"]["CONFIRM"].update({"true_mean": 0.5})),
    "clone_true": ("TRB_RUN_REPORT.json",
                   lambda r: r["measures"]["salt1"].update({"_clone_true": 0.99})),
    "world": ("TRB_WORLDS.json", lambda r: r["salt1"]["FIRST"][0].update({"promoted": 1})),
    "memory_count": ("TRB_RUN_REPORT.json",
                     lambda r: r["memory"]["salt1"]["FIRST"].update(
                         {"entries": r["memory"]["salt1"]["FIRST"]["entries"] + 1})),
    "memory_value": ("TRB_MEMORY.json",
                     lambda r: r["salt1"]["FIRST"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("TRB_MEMORY.json",
                    lambda r: r["salt2"]["CONFIRM"][7].update({"hash": "0" * 64})),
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
    (A / "TRB_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.trb.tamper.v1", "count": len(results), "rejected": good, "results": results}, indent=1))
    print(json.dumps({"rejected": good, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
