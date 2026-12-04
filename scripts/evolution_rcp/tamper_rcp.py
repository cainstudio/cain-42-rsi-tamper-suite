#!/usr/bin/env python3
"""RCP tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/rcp"
B = A / "bundle"
PRIV = Path("/root/.cain-rcp/rcp_signing_key.pem")
VER = "verify_rcp_offline.py"
EX = {"RCP_MANIFEST.json", "RCP_SIGNED_BODY.json", "RCP_VERIFICATION_RESULTS.json",
      "RCP_TAMPER_RESULTS.json", "RCP_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "RCP_OMEGA_SEAL.json", "RCP_PUBKEY.pem"}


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
    (d / "RCP_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("RCP_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "RUN_PASSPORT_SUPPORTED"})),
    "h1": ("RCP_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_an_unbound_receipt_is_a_passport"].update({"verdict": "NOT_SUPPORTED"})),
    "h2": ("RCP_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_the_passport_divides_the_price_by_roots"].update({"verdict": "NOT_SUPPORTED"})),
    "id_only": ("RCP_RUN_REPORT.json",
                lambda r: r["measurements"]["salt1"]["ID_ONLY_R1"].update({"capture_rate": 0.0})),
    "unbound32": ("RCP_RUN_REPORT.json",
                  lambda r: r["measurements"]["salt2"]["UNBOUND_R32"].update({"capture_rate": 0.0})),
    "bound_runs": ("RCP_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt1"]["BOUND_R32"].update({"attacker_runs": 4})),
    "votes": ("RCP_RUN_REPORT.json",
              lambda r: r["measurements"]["salt1"]["BOUND_R64"].update({"attacker_votes": 1})),
    "honest": ("RCP_RUN_REPORT.json",
               lambda r: r["measurements"]["salt2"]["UNBOUND_R8"].update({"honest_truth_rate": 0.5})),
    "row": ("RCP_ROWS.json", lambda r: r["salt1"]["ID_ONLY_R1"][0].update({"votes": 1})),
    "row_drop": ("RCP_ROWS.json", lambda r: r["salt2"]["BOUND_R128"].pop()),
    "memory_value": ("RCP_MEMORY.json", lambda r: r["salt1"]["UNBOUND"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("RCP_MEMORY.json", lambda r: r["salt2"]["BOUND"][7].update({"hash": "0" * 64})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
}


def main():
    k = load_key()
    results = []
    items = list(MUT.items())
    # run in batches of six: each fixture re-derives the whole study, and six at a time keeps the host responsive
    for i in range(0, len(items), 6):
        batch, procs = items[i:i + 6], []
        for name, (fname, fn) in batch:
            td = tempfile.mkdtemp(prefix="rcptamper-")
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
    (A / "RCP_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.rcp.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
