#!/usr/bin/env python3
"""OSR tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/osr"
B = A / "bundle"
PRIV = Path("/root/.cain-osr/osr_signing_key.pem")
VER = "verify_open_offline.py"
EX = {"OSR_MANIFEST.json", "OSR_SIGNED_BODY.json", "OSR_VERIFICATION_RESULTS.json",
      "OSR_TAMPER_RESULTS.json", "OSR_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "OSR_OMEGA_SEAL.json", "OSR_PUBKEY.pem"}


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
    (d / "OSR_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("OSR_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "OPEN_SET_ROUTING_SUPPORTED"})),
    "h1": ("OSR_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_open_beats_closed"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_open_beats_closed"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "open_total": ("OSR_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt1"]["OPEN"].update({"total": 1000})),
    "oracle_total": ("OSR_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt2"]["ORACLE"].update({"total": 1})),
    "admission": ("OSR_RUN_REPORT.json",
                  lambda r: r["measurements"]["salt1"]["OPEN"]["admission"].update({"admitted": "A7"})),
    "membership": ("OSR_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt2"]["OPEN"]["membership"][0].update({"event": "refuse", "agent": "A7"})),
    "f4_frac": ("OSR_RUN_REPORT.json",
                lambda r: r["measurements"]["salt1"]["OPEN"].update({"f4_on_newcomer": [0.0, 0.0, 0.0, 0.0, 0.0]})),
    "refused": ("OSR_RUN_REPORT.json",
                lambda r: r["measurements"]["salt1"]["OPEN"].update({"refused_attempts": 99})),
    "probe_flag": ("OSR_RUN_REPORT.json",
                   lambda r: r["arms"]["salt1"]["OPEN"]["probe"].update({"chain_and_signatures": False, "all_pass": False})),
    "row": ("OSR_ROWS.json", lambda r: r["salt1"]["OPEN"][100].update({"solved": not r["salt1"]["OPEN"][100]["solved"]})),
    "row_drop": ("OSR_ROWS.json", lambda r: r["salt2"]["OPEN"].pop()),
    "probe_rows": ("OSR_PROBES.json", lambda r: r["salt1"]["OPEN"][0].update({"solved": 99})),
    "memory_value": ("OSR_MEMORY.json", lambda r: r["salt1"]["OPEN"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("OSR_MEMORY.json", lambda r: r["salt1"]["OPEN"][7].update({"hash": "0" * 64})),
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
    (A / "OSR_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.osr.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
