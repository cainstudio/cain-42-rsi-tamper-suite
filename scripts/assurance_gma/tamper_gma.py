#!/usr/bin/env python3
"""GMA tamper fixtures: mutate and re-sign where a semantic check must be the one that fails."""
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/gma"; B=A/"bundle"; PRIV=Path("/root/.cain-gma/gma_signing_key.pem"); VER="verify_gma_offline.py"
EX={"GMA_MANIFEST.json","GMA_SIGNED_BODY.json","GMA_VERIFICATION_RESULTS.json","GMA_TAMPER_RESULTS.json","GMA_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","GMA_OMEGA_SEAL.json","GMA_PUBKEY.pem"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def load():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(),password=None)
def rd(p): return json.loads(p.read_text())
def wr(p,o): p.write_text(json.dumps(o,indent=1))
def sign_cert(d,k):
    c=rd(d/"GMA_CERTIFICATE.json"); c.pop("signature",None)
    c["signature"]=k.sign(canon({x:c[x] for x in sorted(c)})).hex(); wr(d/"GMA_CERTIFICATE.json",c)
def resign(d,k):
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    m=rd(d/"MANIFEST.json"); m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs); m.pop("signature",None); m["signature"]=k.sign(canon(m)).hex()
    wr(d/"MANIFEST.json",m); wr(d/"GMA_MANIFEST.json",m); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
CASES=["row_merkle","scope_root","counts","all_valid","snapshot","cert_signature","missing_file"]
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__")); k=load()
    if n=="row_merkle":
        c=rd(d/"GMA_CERTIFICATE.json"); c["rows"][0]["merkle_root"]="0"*64; wr(d/"GMA_CERTIFICATE.json",c); sign_cert(d,k); resign(d,k)
    elif n=="scope_root":
        c=rd(d/"GMA_CERTIFICATE.json"); c["scope_root"]="0"*64; wr(d/"GMA_CERTIFICATE.json",c); sign_cert(d,k); resign(d,k)
    elif n=="counts":
        c=rd(d/"GMA_CERTIFICATE.json"); c["counts"]["negative"]=0; wr(d/"GMA_CERTIFICATE.json",c); sign_cert(d,k); resign(d,k)
    elif n=="all_valid":
        c=rd(d/"GMA_CERTIFICATE.json"); c["rows"][0]["record_valid"]=False; wr(d/"GMA_CERTIFICATE.json",c); sign_cert(d,k); resign(d,k)
    elif n=="snapshot":
        s=rd(d/"GMA_SEAL_SNAPSHOT.json"); first=next(iter(s["entries"])); s["entries"][first]["verdict"]="DENIED"; wr(d/"GMA_SEAL_SNAPSHOT.json",s); resign(d,k)
    elif n=="cert_signature":
        c=rd(d/"GMA_CERTIFICATE.json"); c["counts"]["bundles"]=99; wr(d/"GMA_CERTIFICATE.json",c); resign(d,k)
    elif n=="missing_file":
        (d/"GMA_LIMITATIONS.md").unlink()
    p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in CASES]
    out={"schema":"cain42.gma.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"GMA_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); shutil.copy2(A/"GMA_TAMPER_RESULTS.json",B/"GMA_TAMPER_RESULTS.json"); shutil.copy2(A/"GMA_TAMPER_RESULTS.json",ROOT/"docs/assurance-gma/GMA_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
