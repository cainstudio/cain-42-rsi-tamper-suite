#!/usr/bin/env python3
"""QRG tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/qrg"
B = A / "bundle"
PRIV = Path("/root/.cain-qrg/qrg_signing_key.pem")
VER = "verify_qrg_offline.py"
EX = {"QRG_MANIFEST.json", "QRG_SIGNED_BODY.json", "QRG_VERIFICATION_RESULTS.json",
      "QRG_TAMPER_RESULTS.json", "QRG_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "QRG_OMEGA_SEAL.json", "QRG_PUBKEY.pem"}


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
    (d / "QRG_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("QRG_RUN_REPORT.json",
                lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "QUORUM_RUN_REGISTRY_SUPPORTED"})),
    "h1": ("QRG_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H1_healthy_quorum_closes_rehoming"].update({"verdict": "NOT_SUPPORTED"})),
    "h2": ("QRG_RUN_REPORT.json",
           lambda r: r["hypotheses"]["H2_quorum_breaks_the_merged_count"].update({"verdict": "NOT_SUPPORTED"})),
    "weak_votes": ("QRG_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt1"]["WEAK_PARTITION"].update({"attacker_votes": 48})),
    "q3_votes": ("QRG_RUN_REPORT.json",
                 lambda r: r["measurements"]["salt2"]["QUORUM3_PARTITION"].update({"attacker_votes": 96})),
    "q3_capture": ("QRG_RUN_REPORT.json",
                   lambda r: r["measurements"]["salt1"]["QUORUM3_PARTITION"].update({"capture_rate": 1.0})),
    "min_avail": ("QRG_RUN_REPORT.json",
                  lambda r: r["measurements"]["salt1"]["QUORUM3_PARTITION"].update({"availability_minority": 1.0})),
    "healthy": ("QRG_RUN_REPORT.json",
                lambda r: r["measurements"]["salt1"]["WEAK_HEALTHY"].update({"attacker_votes": 96})),
    "honest": ("QRG_RUN_REPORT.json",
               lambda r: r["measurements"]["salt2"]["SINGLE_HEALTHY"].update({"honest_truth_rate": 0.5})),
    "drill": ("QRG_RUN_REPORT.json", lambda r: r["drill"].update({"duplicate_acks": 3})),
    "row": ("QRG_ROWS.json", lambda r: r["salt1"]["QUORUM3_PARTITION"][0].update({"votes": 1})),
    "row_drop": ("QRG_ROWS.json", lambda r: r["salt2"]["WEAK_PARTITION"].pop()),
    "memory_value": ("QRG_MEMORY.json", lambda r: r["salt1"]["QUORUM3"][5].update({"value": {"tampered": True}})),
    "memory_hash": ("QRG_MEMORY.json", lambda r: r["salt2"]["WEAK"][7].update({"hash": "0" * 64})),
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
            td = tempfile.mkdtemp(prefix="qrgtamper-")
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
    (A / "QRG_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.qrg.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
