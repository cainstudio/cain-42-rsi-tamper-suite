#!/usr/bin/env python3
"""EVD tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/evd"
B = A / "bundle"
PRIV = Path("/root/.cain-evd/evd_signing_key.pem")
VER = "verify_evd_offline.py"
EX = {"EVD_MANIFEST.json", "EVD_SIGNED_BODY.json", "EVD_VERIFICATION_RESULTS.json",
      "EVD_TAMPER_RESULTS.json", "EVD_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "EVD_OMEGA_SEAL.json", "EVD_PUBKEY.pem"}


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
    (d / "EVD_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("EVD_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "CACHE_NOT_A_WITNESS_SUPPORTED"})),
    "h2": ("EVD_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_naive_cache_inflates"].update(
               {"verdict": "NOT_SUPPORTED" if r["hypotheses"]["H2_naive_cache_inflates"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "summary_rate": ("EVD_RUN_REPORT.json",
                     lambda r: r["summary"]["salt1"]["naive_cache"]["null"].update({"promotion_rate": 0.0})),
    "summary_rows": ("EVD_RUN_REPORT.json",
                     lambda r: r["summary"]["salt2"]["ess_cache"]["null"].update({"mean_rows": 64.0})),
    "row_promote": ("EVD_ROWS.json",
                    lambda r: r["salt1"]["ess_cache"]["alt"][3].update({"promote": not r["salt1"]["ess_cache"]["alt"][3]["promote"]})),
    "row_n": ("EVD_ROWS.json", lambda r: r["salt2"]["naive_cache"]["null"][5].update({"n": 128})),
    "row_drop": ("EVD_ROWS.json", lambda r: r["salt1"]["ess_nocache"]["null"].pop()),
    "memory_promote": ("EVD_MEMORY.json",
                       lambda r: r["salt1"]["ess_cache"][7]["value"].update({"promote": not r["salt1"]["ess_cache"][7]["value"]["promote"]})),
    "memory_reads": ("EVD_MEMORY.json",
                     lambda r: r["salt2"]["naive_cache"][9]["value"]["reads"][0].update({"design": (r["salt2"]["naive_cache"][9]["value"]["reads"][0]["design"] + 1) % 12})),
    "memory_hash": ("EVD_MEMORY.json", lambda r: r["salt1"]["ess_cache"][3].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
    "hypothesis_text": ("EVD_PREREGISTRATION.json",
                        lambda r: r["hypotheses"].update({"H3_ess_holds_alpha": "relaxed"})),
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
    (A / "EVD_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.evd.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
