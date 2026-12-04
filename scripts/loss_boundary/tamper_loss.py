#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2];A=R/"artifacts/loss-boundary";B=A/"bundle";P=Path("/root/.cain-loss");W=Path("/tmp/loss-tamper")
EX={"LOSS_MANIFEST.json","LOSS_SIGNED_BODY.json","LOSS_VERIFICATION_RESULTS.json","LOSS_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","LOSS_OMEGA_SEAL.json"}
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
    k=serialization.load_pem_private_key((P/"loss_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"LOSS_MANIFEST.json").read_text());m.pop("signature",None)
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts and not x.name.endswith(("-wal","-shm")))
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs};m["merkle_root"]=merkle(fs)
    (d/"LOSS_SIGNED_BODY.json").write_bytes(canon(m));m["signature"]=k.sign(canon(m)).hex()
    (d/"LOSS_MANIFEST.json").write_text(json.dumps(m,indent=1));(d/"MANIFEST.json").write_text(json.dumps(m,indent=1));(d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
def rw(d,n,fn): p=d/n;o=json.loads(p.read_text());fn(o);p.write_text(json.dumps(o,indent=1))
def main():
    cases=[]
    def c(n):
        def de(fn): cases.append((n,fn));return fn
        return de
    @c("LOSS_1 altered")
    def _(d): rw(d,"LOSS_RUN_REPORT.json",lambda o:o["measurements"]["salt1"]["rows"][0]["loss"][1].__setitem__("solved",not o["measurements"]["salt1"]["rows"][0]["loss"][1]["solved"]))
    @c("arm altered")
    def _(d): rw(d,"LOSS_RUN_REPORT.json",lambda o:o["measurements"]["salt1"]["arms"].__setitem__("LOSS_2",24))
    @c("replacement altered")
    def _(d): rw(d,"LOSS_RUN_REPORT.json",lambda o:o["measurements"]["salt1"]["rows"][0]["replacement"].__setitem__("solved",False))
    @c("H2 verdict flipped")
    def _(d): rw(d,"LOSS_RUN_REPORT.json",lambda o:o["hypotheses"]["H2_monotone_degradation"].__setitem__("verdict","NOT_SUPPORTED"))
    @c("memory value altered")
    def _(d):
        p=d/"LOSS_MEMORY.jsonl";ls=p.read_text().splitlines();e=json.loads(ls[0]);e["value"]["beh"]=[9]*6;ls[0]=json.dumps(e,sort_keys=True);p.write_text("\n".join(ls)+"\n")
    @c("verdict flipped")
    def _(d): rw(d,"LOSS_RUN_REPORT.json",lambda o:o.__setitem__("verdict","NOT_SUPPORTED"))
    @c("preregistration edited")
    def _(d):
        p=d/"LOSS_PREREGISTRATION.json";p.write_bytes(p.read_bytes()+b"\n")
    @c("unlisted extra file")
    def _(d): (d/"EXTRA.md").write_text("x\n")
    out=[]
    for n,fn in cases:
        if W.exists(): shutil.rmtree(W)
        shutil.copytree(B,W);fn(W)
        if n!="unlisted extra file": resign(W)
        r=subprocess.run([sys.executable,"-I",str(W/"verify_loss_offline.py"),str(W)],capture_output=True,text=True)
        tail=(r.stdout+r.stderr).strip().splitlines()[-1:]
        out.append({"case":n,"rejected":r.returncode!=0,"tail":tail});print(n,"REJECTED" if r.returncode!=0 else "ACCEPTED (BAD)",tail)
    ok=all(x["rejected"] for x in out)
    (A/"LOSS_TAMPER_RESULTS.json").write_text(json.dumps({"count":len(out),"rejected":sum(1 for x in out if x["rejected"]),"all_rejected":ok,"cases":out},indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1
if __name__=="__main__": sys.exit(main())
