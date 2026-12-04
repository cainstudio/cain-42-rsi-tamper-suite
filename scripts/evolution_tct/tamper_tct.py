#!/usr/bin/env python3
"""TCT tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/tct"
B = A / "bundle"
PRIV = Path("/root/.cain-tct/tct_signing_key.pem")
VER = "verify_tct_offline.py"
EX = {"TCT_MANIFEST.json", "TCT_SIGNED_BODY.json", "TCT_VERIFICATION_RESULTS.json",
      "TCT_TAMPER_RESULTS.json", "TCT_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "TCT_OMEGA_SEAL.json", "TCT_PUBKEY.pem"}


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
    (d / "TCT_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("TCT_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "TEAM_CONTRACT_SUPPORTED"})),
    "h1": ("TCT_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_team_beats_marginal"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_team_beats_marginal"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "team_total": ("TCT_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt1"]["TEAM"].update({"total": 1000})),
    "oracle_total": ("TCT_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt2"]["ORACLE"].update({"total": 1})),
    "admission": ("TCT_RUN_REPORT.json",
                  lambda r: r["measurements"]["salt1"]["TEAM"]["admission"].update({"admitted": ["A7", "A6"]})),
    "membership": ("TCT_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt2"]["TEAM"]["membership"][0].update({"event": "refuse", "pair": ["A9", "A7"]})),
    "share": ("TCT_RUN_REPORT.json",
              lambda r: r["measurements"]["salt1"]["TEAM"].update({"true_pair_share": [0.0, 0.0, 0.0, 0.0, 0.0]})),
    "probe_flag": ("TCT_RUN_REPORT.json",
                   lambda r: r["arms"]["salt1"]["TEAM"]["probe"].update({"chain_and_signatures": False})),
    "row": ("TCT_ROWS.json", lambda r: r["salt1"]["TEAM"][100].update({"solved": not r["salt1"]["TEAM"][100]["solved"]})),
    "row_drop": ("TCT_ROWS.json", lambda r: r["salt2"]["TEAM"].pop()),
    "probe_rows": ("TCT_PROBES.json", lambda r: r["salt1"]["TEAM"][0].update({"solved": 99})),
    "memory_value": ("TCT_MEMORY.json", lambda r: r["salt1"]["TEAM"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("TCT_MEMORY.json", lambda r: r["salt1"]["TEAM"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
    "contract": ("TCT_RUN_REPORT.json",
                 lambda r: r["measurements"]["salt2"]["TEAM"]["contract"].update({"members": ["A9", "A7"]})),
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
    (A / "TCT_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.tct.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
