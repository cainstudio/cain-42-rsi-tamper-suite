#!/usr/bin/env python3
"""SIB tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/sib"
B = A / "bundle"
PRIV = Path("/root/.cain-sib/sib_signing_key.pem")
VER = "verify_sib_offline.py"
EX = {"SIB_MANIFEST.json", "SIB_SIGNED_BODY.json", "SIB_VERIFICATION_RESULTS.json",
      "SIB_TAMPER_RESULTS.json", "SIB_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "SIB_OMEGA_SEAL.json", "SIB_PUBKEY.pem"}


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
    (d / "SIB_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("SIB_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "PROVENANCE_VOTE_SUPPORTED"})),
    "h1": ("SIB_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_verification_cannot_defeat_duplication"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H1_verification_cannot_defeat_duplication"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "h2": ("SIB_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_provenance_defeats_single_principal"].update({"verdict": "NOT_SUPPORTED"})),
    "dup_key_rate": ("SIB_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt1"]["DUP"]["KEY"].update({"decoy_rate": 0.25, "decoy": 10})),
    "hardened_root": ("SIB_RUN_REPORT.json",
                      lambda r: r["measurements"]["salt2"]["HARDENED"]["ROOT"].update({"decoy_rate": 0.5, "decoy": 20})),
    "honest_truth": ("SIB_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt1"]["HONEST"]["ROOT"].update({"truth_rate": 0.5, "truth": 20})),
    "promoted": ("SIB_RUN_REPORT.json",
                  lambda r: r["measurements"]["salt2"]["DUP"]["KEY"].update({"promoted_p_mean": 0.62})),
    "keys_median": ("SIB_RUN_REPORT.json",
                    lambda r: r["measurements"]["salt1"]["DUP256"].update({"keys_to_flip_median": 1})),
    "roots_median": ("SIB_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt1"]["DUP256"].update({"roots_to_flip_median": 99})),
    "weight": ("SIB_RUN_REPORT.json",
               lambda r: r["measurements"]["salt1"]["DUP256"]["weight"].update({"key": 0.5})),
    "voice": ("SIB_RUN_REPORT.json",
              lambda r: r["measurements"]["salt1"]["DUP256"]["voice"].update({"root": 0.9})),
    "bound": ("SIB_RUN_REPORT.json",
              lambda r: r["analysis"]["root_bound"]["10"].update({"structurally_safe": False})),
    "row": ("SIB_ROWS.json",
            lambda r: r["salt1"]["DUP"][3]["policies"]["KEY"].update({"selected": 99, "decoy": False, "truth": False})),
    "row_drop": ("SIB_ROWS.json", lambda r: r["salt2"]["DUP"].pop()),
    "memory_value": ("SIB_MEMORY.json", lambda r: r["salt1"]["DUP"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("SIB_MEMORY.json", lambda r: r["salt2"]["HARDENED"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
    "drill": ("SIB_RUN_REPORT.json",
              lambda r: r["drill"]["salt1"].update({"distinct": 3})),
}


def main():
    k = load_key()
    results = []
    items = list(MUT.items())
    # run in batches of six: each fixture re-derives the whole study, and six at a time keeps the host responsive
    for i in range(0, len(items), 6):
        batch, procs = items[i:i + 6], []
        for name, (fname, fn) in batch:
            td = tempfile.mkdtemp(prefix="sibtamper-")
            d = Path(td) / "b"
            shutil.copytree(B, d)
            p = d / fname
            obj = json.loads(p.read_text())
            fn(obj)
            p.write_text(json.dumps(obj, indent=1))
            resign(d, k)
            procs.append((name, td, subprocess.Popen([sys.executable, "-I", str(d / VER), str(d)],
                                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)))
        for name, td, proc in procs:
            out, _ = proc.communicate(timeout=900)
            results.append({"mutation": name, "rejected": proc.returncode != 0,
                            "tail": (out.strip().splitlines() or [""])[-1][:120]})
            shutil.rmtree(td, ignore_errors=True)
        print("batch", i // 6 + 1, "done", flush=True)
    ok = sum(x["rejected"] for x in results)
    (A / "SIB_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.sib.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
