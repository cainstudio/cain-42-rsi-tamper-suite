#!/usr/bin/env python3
"""GMX tamper fixtures: anti-retraction attacks, each re-signed where a semantic check must fail."""
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/gmx"; B=A/"bundle"; PRIV=Path("/root/.cain-gma/gma_signing_key.pem"); VER="verify_gmx_offline.py"
EX={"GMX_MANIFEST.json","GMX_SIGNED_BODY.json","GMX_VERIFICATION_RESULTS.json","GMX_TAMPER_RESULTS.json","GMX_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","GMX_OMEGA_SEAL.json","GMX_PUBKEY.pem"}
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
def sign_cert(d,k):
    c=json.loads((d/"GMX_CERTIFICATE.json").read_text()); c.pop("signature",None)
    c["signature"]=k.sign(canon({x:c[x] for x in sorted(c)})).hex(); (d/"GMX_CERTIFICATE.json").write_text(json.dumps(c,indent=1))
def resign(d,k):
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    m=json.loads((d/"MANIFEST.json").read_text()); m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; m["merkle_root"]=merkle(fs); m.pop("signature",None); m["signature"]=k.sign(canon(m)).hex()
    (d/"MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"GMX_MANIFEST.json").write_text(json.dumps(m,indent=1)); (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n")
NEG="e467-rpl-reproduction-gate-2026-11-28"
CASES=["drop_negative","swap_root","upgrade_negative","scope_root","fake_member","missing_predecessor","cert_signature"]
def run_case(n,tmp):
    d=Path(tmp)/n; shutil.copytree(B,d,ignore=shutil.ignore_patterns("__pycache__")); k=load()
    c=json.loads((d/"GMX_CERTIFICATE.json").read_text())
    if n=="drop_negative":
        c["rows"]=[r for r in c["rows"] if r["name"]!=NEG]; c["scope"]=[r["name"] for r in c["rows"]]
    elif n=="swap_root":
        for r in c["rows"]:
            if r["name"]==NEG: r["merkle_root"]="0"*64
    elif n=="upgrade_negative":
        for r in c["rows"]:
            if r["name"]==NEG: r["negative"]=False; r["verdict"]="REPRODUCTION_GATE_SUPPORTED"
    elif n=="scope_root":
        c["scope_root"]="0"*64
    elif n=="fake_member":
        fake={"name":"fake-unsealed-2026-11-29","verdict":"SUPPORTED","negative":False,"verifier":"x.py","verifier_exit":0,
              "checks_passed":1,"checks_total":1,"auditor_verdict":"SUPPORTED","seal":"OMEGA-000000000","seal_number":0,
              "seal_verdict":"ALLOWED","merkle_root":"1"*64,"merkle_matches_seal":True,"record_valid":True,"evidence_url":""}
        c["rows"].append(fake); c["scope"].append(fake["name"])
    if n=="missing_predecessor":
        (d/"GMA_PREDECESSOR.json").unlink(); resign(d,k); p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
        return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
    if n!="cert_signature":
        (d/"GMX_CERTIFICATE.json").write_text(json.dumps(c,indent=1)); sign_cert(d,k)
    else:
        c["counts"]["bundles"]=99; (d/"GMX_CERTIFICATE.json").write_text(json.dumps(c,indent=1))
    resign(d,k)
    p=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
    return {"mutation":n,"rejected":p.returncode!=0,"detail":next((l.strip() for l in p.stdout.splitlines() if '"failed"' in l),"")[:160]}
def main():
    with tempfile.TemporaryDirectory() as tmp: res=[run_case(n,tmp) for n in CASES]
    out={"schema":"cain42.gmx.tamper.v1","count":len(res),"rejected":sum(1 for r in res if r["rejected"]),"results":res}
    (A/"GMX_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); shutil.copy2(A/"GMX_TAMPER_RESULTS.json",B/"GMX_TAMPER_RESULTS.json"); shutil.copy2(A/"GMX_TAMPER_RESULTS.json",ROOT/"docs/assurance-gmx/GMX_TAMPER_RESULTS.json")
    print(json.dumps(out,indent=1)); return 0 if out["rejected"]==out["count"] else 1
if __name__=="__main__": sys.exit(main())
