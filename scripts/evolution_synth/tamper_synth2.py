#!/usr/bin/env python3
"""Tamper suite for SYNTH-2; every case must make the standalone verifier fail."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; B = ROOT / "artifacts/synth/bundle2"
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def rehash(d):
    from cryptography.hazmat.primitives import serialization
    SKIP = {"MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json"}
    files = {p.name: sha(p.read_bytes()) for p in sorted(d.iterdir()) if p.is_file() and p.name not in SKIP}
    man = json.loads((d / "MANIFEST.json").read_text()); man["files"] = files
    key = serialization.load_pem_private_key((ROOT/"artifacts/synth/work/synth_signing_key.pem").read_bytes(), password=None)
    man["signature"] = key.sign(canon(files)).hex()
    (d/"MANIFEST.json").write_text(json.dumps(man, indent=1, sort_keys=True))
    (d/"MERKLE_ROOT.txt").write_text(sha(canon(files))+"\n")
def run(d):
    r = subprocess.run([sys.executable, str(d/"verify_synth2_offline.py"), str(d)], capture_output=True, text=True)
    return r.returncode
def case(name, mutate, resign=True):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)/"b"; shutil.copytree(B, d); mutate(d)
        if resign: rehash(d)
        rc = run(d); return {"case": name, "rejected": rc != 0}
def m_sealed(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["rows"][0]["sealed"] += 0.02
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_meta(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["rows"][0]["candidates"][0]["meta_dev"] += 0.05
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_choice(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["rows"][0]["best_genome"]["maxd"] = 2
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_hyp(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["hypotheses"]["H2_advantage_shrinks_with_budget"] = True
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_verdict(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["verdict"] = "WARM_START_CURVE_AND_GUARD_SUPPORTED"
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_salt(d):
    s = json.loads((d/"SALTS2.revealed.json").read_text()); s["sealed"][0] = "00"*16
    (d/"SALTS2.revealed.json").write_text(json.dumps(s))
def m_guard(d):
    s = json.loads((d/"SYNTH2_SELECTED.json").read_text()); s["rows"]["D3"][0]["sealed"] = 0.0
    (d/"SYNTH2_SELECTED.json").write_text(json.dumps(s))
def m_guardmean(d):
    r = json.loads((d/"SYNTH2_RUN_REPORT.json").read_text()); r["guard"]["DNF2"]["guarded"] = 0.5
    (d/"SYNTH2_RUN_REPORT.json").write_text(json.dumps(r))
def m_root(d):
    (d/"MERKLE_ROOT.txt").write_text("0"*64+"\n")
def m_prereg(d):
    p = json.loads((d/"SYNTH2_PREREGISTRATION.json").read_text()); p["gates"] = p["gates"][:-1]
    (d/"SYNTH2_PREREGISTRATION.json").write_text(json.dumps(p))
cases = [("row_sealed", m_sealed, True), ("hypothesis_flipped", m_hyp, True),
         ("guard_program", m_guard, True), ("merkle_root", m_root, False),
         ("verdict_changed", m_verdict, True), ("preregistration", m_prereg, True)]
out = [case(*c) for c in cases]
rej = sum(1 for o in out if o["rejected"])
res = {"schema": "cain42.synth2.tamper.v1", "count": len(out), "rejected": rej, "cases": out}
(ROOT/"artifacts/synth/SYNTH2_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
print(json.dumps(res, indent=1))
sys.exit(0 if rej == len(out) else 1)
