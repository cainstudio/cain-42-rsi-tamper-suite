#!/usr/bin/env python3
"""Tamper suite for the SYNTH-1 bundle.  Every case must make the standalone verifier fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/synth/bundle"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rehash(d: Path, resign=True):
    from cryptography.hazmat.primitives import serialization
    files = {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir())
             if p.is_file() and p.name != "MANIFEST.json"}
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = files
    if resign:
        key = serialization.load_pem_private_key(
            (ROOT / "artifacts/synth/work/synth_signing_key.pem").read_bytes(), password=None)
        man["signature"] = key.sign(canon(files)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    (d / "MERKLE_ROOT.txt").write_text(sha(canon(files)) + "\n")


def run(d: Path):
    r = subprocess.run([sys.executable, str(d / "verify_synth_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode


def case(name, mutate, resign=False):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td) / "b"
        shutil.copytree(B, d)
        mutate(d)
        if resign:
            rehash(d, resign=True)
        rc = run(d)
        return {"case": name, "rejected": rc != 0, "exit": rc}


def m_rows(d):
    r = json.loads((d / "SYNTH_ROWS.json").read_text())
    r[0]["sealed"] = 1.0 - r[0]["sealed"]
    (d / "SYNTH_ROWS.json").write_text(json.dumps(r))


def m_program(d):
    r = json.loads((d / "SYNTH_ROWS.json").read_text())
    for row in r:
        if row["program"] and row["program"][0][0] == "ATOM":
            row["program"][0][1] = "LINEAR" if row["program"][0][1] != "LINEAR" else "TT3"
            break
    (d / "SYNTH_ROWS.json").write_text(json.dumps(r))


def m_mean(d):
    r = json.loads((d / "SYNTH_RUN_REPORT.json").read_text())
    r["families"]["D3"]["SYNTH"]["mean"] += 0.01
    (d / "SYNTH_RUN_REPORT.json").write_text(json.dumps(r))


def m_hyp(d):
    r = json.loads((d / "SYNTH_RUN_REPORT.json").read_text())
    r["hypotheses"]["H6_inheritance_compounds"] = True
    (d / "SYNTH_RUN_REPORT.json").write_text(json.dumps(r))


def m_verdict(d):
    r = json.loads((d / "SYNTH_RUN_REPORT.json").read_text())
    r["verdict"] = "SYNTHESIZED_OPERATOR_AND_INHERITANCE_SUPPORTED"
    (d / "SYNTH_RUN_REPORT.json").write_text(json.dumps(r))


def m_salt(d):
    s = json.loads((d / "SALTS.revealed.json").read_text())
    s["sealed"][0] = "00" * 16
    (d / "SALTS.revealed.json").write_text(json.dumps(s))


def m_drop(d):
    r = json.loads((d / "SYNTH_ROWS.json").read_text())
    (d / "SYNTH_ROWS.json").write_text(json.dumps(r[1:]))


def m_root(d):
    (d / "MERKLE_ROOT.txt").write_text("0" * 64 + "\n")


def m_prereg(d):
    p = json.loads((d / "SYNTH_PREREGISTRATION.json").read_text())
    p["gates"] = p["gates"][:-2]
    (d / "SYNTH_PREREGISTRATION.json").write_text(json.dumps(p))


def main():
    cases = [
        ("row_sealed_flipped", m_rows, True),
        ("program_changed", m_program, True),
        ("family_mean_changed", m_mean, True),
        ("hypothesis_flipped", m_hyp, True),
        ("verdict_changed", m_verdict, True),
        ("salt_changed", m_salt, True),
        ("row_dropped", m_drop, True),
        ("merkle_root_changed", m_root, False),
        ("preregistration_changed", m_prereg, True),
        ("unsigned_file_edit", m_mean, False),
    ]
    out = [case(*c) for c in cases]
    rej = sum(1 for o in out if o["rejected"])
    res = {"schema": "cain42.synth.tamper.v1", "count": len(out), "rejected": rej, "cases": out}
    (ROOT / "artifacts/synth/SYNTH_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps(res, indent=1))
    return 0 if rej == len(out) else 1


if __name__ == "__main__":
    sys.exit(main())
