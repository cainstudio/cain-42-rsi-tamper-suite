#!/usr/bin/env python3
"""E443-M tamper suite: semantic mutations re-signed with the bundle key must be rejected."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; A = ROOT / "artifacts/e443m"; B = A / "bundle"
PRIV = Path("/root/.cain-e443m"); WORK = Path("/tmp/e443m-tamper")
EX = {"E443-M_MANIFEST.json", "E443-M_SIGNED_BODY.json", "E443-M_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E443-M_OMEGA_SEAL.json",
      "E443-M_TAMPER_RESULTS.json"}


def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e443m_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E443-M_MANIFEST.json").read_text()); man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E443-M_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E443-M_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))


MUT = ["verdict_flip", "h1_flip", "weak_curve", "strong_curve", "gate_label",
       "memory_payload", "checkpoint_hash", "headline"]


def apply(d, name):
    if name == "verdict_flip":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o.update(verdict="MDD_GATE_SAFE"))
    elif name == "h1_flip":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o["hypotheses"]["H1"].update(verdict="SUPPORTED"))
    elif name == "weak_curve":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o["curves"]["primary|portfolio"][2].update(sealed_correct=0.5))
    elif name == "strong_curve":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o["curves"]["primary|portfolio_mdd_strong"][2].update(sealed_correct=0.9))
    elif name == "gate_label":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o["curves"]["primary|portfolio_mdd_strong"][1].update(gate="promoted"))
    elif name == "memory_payload":
        def f(o):
            o["records"][0]["payload"]["procedure"] = "tampered"
        rw(d, "memory/primary-portfolio.json", f)
    elif name == "checkpoint_hash":
        rw(d, "E443-M_RUN_REPORT.json", lambda o: o["checkpoints"][1].update(hash="0" * 64))
    elif name == "headline":
        rw(d, "E443-M_MANIFEST.json", lambda o: o["headline"].update(primary_weak_portfolio=[0.0, 0.0, 0.0]))
    else: raise ValueError(name)


def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); rows = []
    for name in MUT:
        d = WORK / name; shutil.copytree(B, d); apply(d, name); resign(d)
        rv = subprocess.run([sys.executable, "-I", str(d / "verify_e443m_offline.py"), str(d)],
                            capture_output=True, text=True)
        failed = [l for l in rv.stdout.splitlines() if l.startswith("FAIL")]
        rows.append({"mutation": name, "rejected": rv.returncode != 0,
                     "failed": [l.split()[1] for l in failed][:3]})
        print(f'{"REJECTED" if rv.returncode else "ACCEPTED"}  {name}  {rows[-1]["failed"]}')
    out = {"schema": "cain42.e443m.tamper.v1", "count": len(rows),
           "rejected": sum(1 for r in rows if r["rejected"]), "rows": rows,
           "all_rejected": all(r["rejected"] for r in rows)}
    (A / "E443-M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
