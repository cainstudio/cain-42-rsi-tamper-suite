import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/cev"; B=A/"bundle"; PRIV=Path("/root/.cain-cev/cev_signing_key.pem")
VER="verify_cev_offline.py"; EX={"MANIFEST.json","CEV_MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","CEV_OMEGA_SEAL.json","CEV_PUBKEY.pem","CEV_SIGNED_BODY.json","CEV_VERIFICATION.json","CEV_TAMPER.json"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def main():
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key(PRIV.read_bytes(),password=None)
    MUT={
     "verdict":("CEV_RUN_REPORT.json",lambda r:r.update({"verdict":"NOT_SUPPORTED" if r["verdict"]!="NOT_SUPPORTED" else "EVALUATOR_QUORUM_REQUIRED"})),
     "h1":("CEV_RUN_REPORT.json",lambda r:r["hypotheses"]["H1_one_colluder_defeats_binding"].update({"verdict":"NOT_SUPPORTED" if r["hypotheses"]["H1_one_colluder_defeats_binding"]["verdict"]=="SUPPORTED" else "SUPPORTED"})),
     "summary":("CEV_RUN_REPORT.json",lambda r:r["summary"]["salt1"]["collude1"].update({"false_promotion":0.0})),
     "row":("CEV_ROWS.json",lambda r:r["salt1"]["quorum2of3"][3].update({"detected":False})),
     "memory":("CEV_MEMORY.json",lambda r:r["salt1"]["collude1"][2].update({"hash":"0"*64})),
     "salt":("SALTS.json",lambda r:r.update({"salt1":"0"*64})),
    }
    res=[]
    for name,(f,fn) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/"b"; shutil.copytree(B,d)
            p=d/f; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
            fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX)
            man=json.loads((d/"MANIFEST.json").read_text()); man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}
            man["merkle_root"]=merkle(fs); man.pop("signature",None); man["signature"]=k.sign(canon(man)).hex()
            (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
            r=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
            res.append({"mutation":name,"rejected":r.returncode!=0})
    ok=sum(x["rejected"] for x in res); (A/"CEV_TAMPER.json").write_text(json.dumps({"count":len(res),"rejected":ok,"results":res},indent=1))
    print(json.dumps({"rejected":ok,"count":len(res),"failed":[x for x in res if not x["rejected"]]}))
main()
