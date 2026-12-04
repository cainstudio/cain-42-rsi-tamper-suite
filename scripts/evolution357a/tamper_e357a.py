#!/usr/bin/env python3
"""E357-A tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e357a"; B=A/"bundle"; PRIV=Path("/root/.cain-e357a"); WORK=Path("/tmp/e357a-tamper")
EX={"E357A_MANIFEST.json","E357A_SIGNED_BODY.json","E357A_VERIFICATION_RESULTS.json","E357A_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E357A_OMEGA_SEAL.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(paths):
    leaves=sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    return leaves[0] if leaves else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/"e357a_signing_key.pem").read_bytes(),password=None)
    man=json.loads((d/"E357A_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}; man["merkle_root"]=merkle(files)
    (d/"E357A_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"]=k.sign(canon(man)).hex()
    (d/"E357A_MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def rw(d,name,fn):
    p=d/name; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e357a_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1:]
def main():
    out=[]; cases=[]
    def case(n):
        def deco(fn): cases.append((n,fn)); return fn
        return deco
    @case("anchored lift failed")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["anchored"][0].__setitem__("ok",False))
    @case("anchor sequence removed")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["anchored"][0].__setitem__("anchor_sequence",None))
    @case("receipt digest tampered")
    def _(d):
        def f(o):
            r=o["anchored"][0]["anchor_receipt"]; g=r["digest"]; r["digest"]=("0" if g[0]!="0" else "1")+g[1:]
        rw(d,"E357A_RUN_REPORT.json",f)
    @case("down accepted")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["down"].__setitem__("ok",True))
    @case("down row written")
    def _(d):
        def f(o):
            row=dict(o["ledger"][0]); row["principal"]="agent:e357a:down"; o["ledger"].append(row)
        rw(d,"E357A_RUN_REPORT.json",f)
    @case("unanchored has sequence")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["unanchored"].__setitem__("anchor_sequence",1))
    @case("ledger row removed")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["ledger"].pop())
    @case("H1 flipped")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["hypotheses"]["H1_anchored_lifts_accepted"].__setitem__("verdict","NOT_SUPPORTED"))
    @case("verdict flipped")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o.__setitem__("verdict","NOT_SUPPORTED" if o["verdict"]=="ANCHOR_BEFORE_ACCEPT" else "ANCHOR_BEFORE_ACCEPT"))
    @case("prereg edited")
    def _(d):
        p=d/"E357A_PREREGISTRATION.json"; p.write_bytes(p.read_bytes()+b"\n")
    @case("headline edited")
    def _(d): rw(d,"E357A_MANIFEST.json",lambda o: o["headline"].__setitem__("verdict","NOT_SUPPORTED"))
    @case("summary edited")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["hypotheses"]["H3_anchor_down_fails_closed"].__setitem__("verdict","NOT_SUPPORTED"))
    @case("external obtained")
    def _(d): rw(d,"E357A_RUN_REPORT.json",lambda o: o["hypotheses"]["H6_external_review"].__setitem__("verdict","SUPPORTED"))
    @case("status removed")
    def _(d):
        p=d/"E357A_PUBLIC_SUMMARY.md"; p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL",""))
    @case("file changed")
    def _(d):
        p=d/"E357A_FINAL_REPORT.md"; p.write_text(p.read_text()+"\nextra\n")
    for n,fn in cases:
        if WORK.exists(): shutil.rmtree(WORK)
        shutil.copytree(B,WORK); fn(WORK)
        if n!="file changed": resign(WORK)
        rc,tail=run(WORK); out.append({"case":n,"rejected":rc!=0,"tail":tail}); print(n,"REJECTED" if rc!=0 else "ACCEPTED (BAD)",tail)
    ok=all(x["rejected"] for x in out)
    (A/"E357A_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected"); return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
