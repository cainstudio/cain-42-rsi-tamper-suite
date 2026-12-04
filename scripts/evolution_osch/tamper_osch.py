#!/usr/bin/env python3
"""OSCH tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/osch"
B = A / "bundle"
PRIV = Path("/root/.cain-osch/osch_signing_key.pem")
VER = "verify_osch_offline.py"
EX = {"OSCH_MANIFEST.json", "OSCH_SIGNED_BODY.json", "OSCH_VERIFICATION_RESULTS.json",
      "OSCH_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "OSCH_OMEGA_SEAL.json", "OSCH_PUBKEY.pem"}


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


def resign(d: Path, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "OSCH_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


MUT = {
    "verdict": ("OSCH_RUN_REPORT.json", lambda r: r.update({"verdict": "NOT_SUPPORTED"})),
    "h1_verdict": ("OSCH_RUN_REPORT.json",
                   lambda r: r["hypotheses"]["H1_scheduler_beats_uniform"].update({"verdict": "NOT_SUPPORTED"})),
    "solved": ("OSCH_RUN_REPORT.json",
               lambda r: r["measurements"]["salt1"]["COMMIT"].update({"missions": [96, 96, 96]})),
    "oracle": ("OSCH_RUN_REPORT.json",
               lambda r: r["measurements"]["salt2"]["ORACLE"].update({"missions": [1, 1, 1]})),
    "row": ("OSCH_ROWS.json", lambda r: r["salt1"]["COMMIT"][0].update({"y": not r["salt1"]["COMMIT"][0]["y"]})),
    "row_drop": ("OSCH_ROWS.json", lambda r: r["salt1"]["COMMIT"].pop()),
    "memory_head": ("OSCH_RUN_REPORT.json",
                    lambda r: r["arms"]["salt1"]["COMMIT"]["missions"][2]["memory"].update({"head": "0" * 64})),
    "probe": ("OSCH_RUN_REPORT.json",
              lambda r: r["arms"]["salt1"]["TRUST"]["probe"].update({"chain_and_signatures": False, "all_pass": False})),
    "salt": ("SALTS.json", lambda r: r.update({"salt1": "0" * 64})),
    "hyp_detail": ("OSCH_RUN_REPORT.json",
                   lambda r: r["hypotheses"]["H2_oracle_recovery"]["detail"]["salt1"].update({"fraction_of_oracle": 1.0})),
    "meas_entries": ("OSCH_RUN_REPORT.json",
                     lambda r: r["measurements"]["salt2"]["AUDITED"].update({"memory_entries": 0})),
}


def main():
    k = load_key()
    results = []
    for name, (fname, fn) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            p = d / fname
            if fn is None:
                p.write_text(p.read_text().replace("192", "1922"))
            elif fname.endswith(".json"):
                obj = json.loads(p.read_text())
                fn(obj)
                p.write_text(json.dumps(obj, indent=1))
            else:
                p.write_text(p.read_text().replace("192", "1922"))
            resign(d, k)
            r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
            results.append({"mutation": name, "rejected": r.returncode != 0,
                            "tail": (r.stdout.strip().splitlines() or [""])[-1][:120]})
    ok = sum(x["rejected"] for x in results)
    (A / "OSCH_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.osch.tamper.v1", "count": len(results), "rejected": ok, "results": results}, indent=1))
    print(json.dumps({"rejected": ok, "count": len(results),
                      "failed": [x["mutation"] for x in results if not x["rejected"]]}, indent=1))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
