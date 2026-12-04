#!/usr/bin/env python3
"""Semantic tamper suite: each mutation re-signs the manifest with the study key; the auditor must still reject."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
R = Path(__file__).resolve().parents[2]; A = R/"artifacts/gtx"; B = A/"bundle"
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
from cryptography.hazmat.primitives import serialization as ser
K = ser.load_pem_private_key(Path("/root/.cain-gtx/gtx_signing_key.pem").read_bytes(), password=None)
def resign(d):
    m = json.loads((d/"MANIFEST.json").read_text()); b = m["body"]
    for f in b["files"]: b["files"][f] = sha((d/f).read_bytes())
    l = sorted(b["files"].values())
    while len(l) > 1:
        if len(l) % 2: l.append(l[-1])
        l = [sha((l[i] + l[i+1]).encode()) for i in range(0, len(l), 2)]
    b["merkle_root"] = l[0]; (d/"MERKLE_ROOT.txt").write_text(l[0] + "\n")
    (d/"MANIFEST.json").write_text(json.dumps({"body": b, "signature": K.sign(canon(b)).hex()}, indent=1))
def edit(f, fn):
    def g(d): o = json.loads((d/f).read_text()); fn(o); (d/f).write_text(json.dumps(o)); resign(d)
    return g
def flip_h1(o): o["hypotheses"]["H1_transfer"] = "NOT_SUPPORTED" if o["hypotheses"]["H1_transfer"] == "SUPPORTED" else "SUPPORTED"
def row_ll(o): o[0]["logloss"] = round(o[0]["logloss"] * 0.5, 6)
def admit_poison(o):
    for v in o["salts"]["primary"]["verdicts"]:
        if v["agent"] == "mallory": v["admitted"] = True
def mem_val(o): r = o["primary"]["rows"][3]; r["body"] = r["body"].replace("1", "2", 1)
def drop_row(o): o.pop(5)
def ci(o): o["analysis"]["primary"]["transfer_low"][1] += 0.05
def salt(o): o["salts"]["primary"] = "00" * 16
def probe(o): o["salts"]["primary"]["probes"]["tamper_detected"] = False
CASES = {"flip_H1": edit("GTX_RUN.json", flip_h1), "row_logloss": edit("GTX_ROWS.json", row_ll), "admit_poison": edit("GTX_RUN.json", admit_poison),
         "memory_value": edit("GTX_MEMORY.json", mem_val), "drop_row": edit("GTX_ROWS.json", drop_row), "inflate_ci": edit("GTX_RUN.json", ci),
         "change_salt": edit("GTX_SALTS.json", salt), "fake_probe": edit("GTX_RUN.json", probe),
         "unlisted_file": lambda d: (d/"extra.json").write_text("{}")}
out = {}
for n, f in CASES.items():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)/"b"; shutil.copytree(B, d); f(d)
        r = subprocess.run([sys.executable, "-I", str(d/"verify_gtx_offline.py"), str(d)], capture_output=True, text=True)
        out[n] = r.returncode != 0
res = {"count": len(out), "rejected": sum(out.values()), "cases": out}; print(json.dumps(res, indent=1))
(A/"GTX_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
