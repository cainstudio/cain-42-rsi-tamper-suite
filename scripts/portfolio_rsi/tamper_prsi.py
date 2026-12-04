#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2]; A=R/"artifacts/portfolio-rsi"; B=A/"bundle"; P=Path("/root/.cain-prsi"); W=Path("/tmp/prsi-tamper")
EX={"PRSI_MANIFEST.json","PRSI_SIGNED_BODY.json","PRSI_VERIFICATION_RESULTS.json","PRSI_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","PRSI_OMEGA_SEAL.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((P/"prsi_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"PRSI_MANIFEST.json").read_text()); m.pop("signature",None)
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs)
    (d/"PRSI_SIGNED_BODY.json").write_bytes(canon(m)); m["signature"]=k.sign(canon(m)).hex()
    (d/"PRSI_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def rw(d,n,fn): p=d/n;o=json.loads(p.read_text());fn(o);p.write_text(json.dumps(o,indent=1))
def main():
    cases=[]
    def c(n):
        def de(fn): cases.append((n,fn)); return fn
        return de
    @c("rank altered")
    def _(d): rw(d,"PRSI_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["rank"].__setitem__(0,o["raw"]["salt1"]["rank"][1]))
    @c("truth acceptance altered")
    def _(d): rw(d,"PRSI_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["truth_rows"][0].__setitem__("accepted",1-o["raw"]["salt1"]["truth_rows"][0]["accepted"]))
    @c("arm value altered")
    def _(d): rw(d,"PRSI_RUN_REPORT.json",lambda o:o["raw"]["salt1"]["arms"]["TOP3_ANY"].__setitem__(0,0.99))
    @c("H3 verdict flipped")
    def _(d): rw(d,"PRSI_RUN_REPORT.json",lambda o:o["hypotheses"]["H3_no_extra_false_accepts"].__setitem__("verdict","SUPPORTED"))
    @c("memory mean altered")
    def _(d):
        p=d/"PRSI_MEMORY.jsonl";ls=p.read_text().splitlines();e=json.loads(ls[0]);e["value"]["mean"]=0.99;ls[0]=json.dumps(e,sort_keys=True);p.write_text("\n".join(ls)+"\n")
    @c("claim procedure changed")
    def _(d):
        p=d/"PRSI_MEMORY.jsonl";ls=[json.loads(x) for x in p.read_text().splitlines()]
        for e in ls:
            if e["kind"]=="claim": e["value"]["procedure"]="x"
        p.write_text("\n".join(json.dumps(e,sort_keys=True) for e in ls)+"\n")
    @c("verdict flipped")
    def _(d): rw(d,"PRSI_RUN_REPORT.json",lambda o:o.__setitem__("verdict","PORTFOLIO_PROMOTION_SUPPORTED"))
    @c("preregistration edited")
    def _(d):
        p=d/"PRSI_PREREGISTRATION.json";p.write_bytes(p.read_bytes()+b"\n")
    @c("unlisted extra file")
    def _(d): (d/"EXTRA.md").write_text("x\n")
    out=[]
    for n,fn in cases:
        if W.exists(): shutil.rmtree(W)
        shutil.copytree(B,W);fn(W)
        if n!="unlisted extra file": resign(W)
        r=subprocess.run([sys.executable,"-I",str(W/"verify_prsi_offline.py"),str(W)],capture_output=True,text=True)
        tail=(r.stdout+r.stderr).strip().splitlines()[-1:]
        out.append({"case":n,"rejected":r.returncode!=0,"tail":tail});print(n,"REJECTED" if r.returncode!=0 else "ACCEPTED (BAD)",tail)
    ok=all(x["rejected"] for x in out)
    (A/"PRSI_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
