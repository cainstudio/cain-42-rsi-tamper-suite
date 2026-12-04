#!/usr/bin/env python3
"""EXS tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/exs"
B = A / "bundle"
PRIV = Path("/root/.cain-exs/exs_signing_key.pem")
VER = "verify_exs_offline.py"
EX = {"EXS_MANIFEST.json", "EXS_SIGNED_BODY.json", "EXS_VERIFICATION_RESULTS.json",
      "EXS_TAMPER_RESULTS.json", "EXS_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "EXS_OMEGA_SEAL.json", "EXS_PUBKEY.pem"}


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
    (d / "EXS_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("EXS_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "EXPERIMENT_SET_COMMITMENT_SUPPORTED"})),
    "h1": ("EXS_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_selection_and_fake_confirmation_inflate"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_selection_and_fake_confirmation_inflate"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "summary_declared": ("EXS_RUN_REPORT.json",
                         lambda r: r["summary"]["salt1"]["scan_only"]["null"].update({"declared": 0.0})),
    "summary_correct": ("EXS_RUN_REPORT.json",
                        lambda r: r["summary"]["salt2"]["committed_pool"]["global"].update({"correct": 0.0})),
    "row_declared": ("EXS_ROWS.json",
                     lambda r: r["salt1"]["topup_fresh"]["local"][3].update({"declared": not r["salt1"]["topup_fresh"]["local"][3]["declared"]})),
    "row_selected": ("EXS_ROWS.json", lambda r: r["salt2"]["committed_best_bonf"]["local"][5].update({"selected": 0})),
    "row_overlap": ("EXS_ROWS.json", lambda r: r["salt1"]["topup_fresh"]["null"][2].update({"overlap": 16})),
    "row_drop": ("EXS_ROWS.json", lambda r: r["salt2"]["scan_only"]["null"].pop()),
    "memory_declared": ("EXS_MEMORY.json",
                        lambda r: r["salt1"]["topup_fresh"][7]["value"].update({"declared": not r["salt1"]["topup_fresh"][7]["value"]["declared"]})),
    "memory_reads": ("EXS_MEMORY.json",
                     lambda r: r["salt2"]["committed_pool"][9]["value"]["reads"][0].update(
                         {"design": (r["salt2"]["committed_pool"][9]["value"]["reads"][0]["design"] + 1) % 12})),
    "memory_hash": ("EXS_MEMORY.json", lambda r: r["salt1"]["scan_only"][3].update({"hash": "0" * 64})),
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
    (A / "EXS_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.exs.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
