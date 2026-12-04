#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/pri"; B=A/"bundle"; PRIV=Path("/root/.cain-pri/pri_signing_key.pem"); VER="verify_pri_offline.py"
EX={"PRI_MANIFEST.json","PRI_SIGNED_BODY.json","PRI_VERIFICATION_RESULTS.json","PRI_TAMPER_RESULTS.json","PRI_PUBLIC_CHECK.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","PRI_OMEGA_SEAL.json","PRI_PUBKEY.pem"}
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def merkle(ps):
    l=sorted(sha(p.read_bytes()) for p in ps)
    while len(l)>1:
        if len(l)%2: l.append(l[-1])
        l=[sha((l[i]+l[i+1]).encode()) for i in range(0,len(l),2)]
    return l[0] if l else sha(b"")
def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(),password=None)
def resign(d,k):
    fs=sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man=json.loads((d/"MANIFEST.json").read_text()); man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in fs}; man["merkle_root"]=merkle(fs); man.pop("signature",None); man["signature"]=k.sign(canon(man)).hex()
    (d/"MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"PRI_MANIFEST.json").write_text(json.dumps(man,indent=1)); (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
MUT={"verdict":("PRI_RUN_REPORT.json",lambda r:r.update({"verdict":"NOT_SUPPORTED" if r["verdict"]!="NOT_SUPPORTED" else "PRIORITY_ANCHOR_SUPPORTED"})),
 "h1":("PRI_RUN_REPORT.json",lambda r:r["hypotheses"]["H1_a_declared_time_is_captured"].update({"verdict":"NOT_SUPPORTED" if r["hypotheses"]["H1_a_declared_time_is_captured"]["verdict"]=="SUPPORTED" else "SUPPORTED"})),
 "h2":("PRI_RUN_REPORT.json",lambda r:r["hypotheses"]["H2_an_anchor_resolves_priority"].update({"ok":False,"verdict":"NOT_SUPPORTED"})),
 "timestamp":("PRI_RUN_REPORT.json",lambda r:r["measures"]["salt1"]["TIMESTAMP"].update({"wrong":0,"wrong_rate":0.0})),
 "anchors":("PRI_RUN_REPORT.json",lambda r:r["measures"]["salt2"]["ANCHOR_REQUIRED"].update({"anchors":999})),
 "clocks":("PRI_RUN_REPORT.json",lambda r:r["measures"]["salt1"].update({"declared_order_disagrees":0.0})),
 "world":("PRI_WORLDS.json",lambda r:r["salt1"]["ANCHOR"][0].update({"order":["b0"]*12})),
 "memory_count":("PRI_RUN_REPORT.json",lambda r:r["memory"]["salt1"]["ANCHOR"].update({"entries":r["memory"]["salt1"]["ANCHOR"]["entries"]+1})),
 "memory_value":("PRI_MEMORY.json",lambda r:r["salt1"]["ANCHOR"][5].update({"value":{"tampered":True}})),
 "memory_hash":("PRI_MEMORY.json",lambda r:r["salt2"]["ARRIVAL"][7].update({"hash":"0"*64})),
 "salt":("SALTS.json",lambda r:r.update({"salt1":"0"*64}))}
def main():
    k=load_key(); res=[]
    for n,(fn,ff) in MUT.items():
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/"b"; shutil.copytree(B,d); p=d/fn; o=json.loads(p.read_text()); ff(o); p.write_text(json.dumps(o,indent=1)); resign(d,k)
            r=subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
            res.append({"mutation":n,"rejected":r.returncode!=0,"tail":(r.stdout.strip().splitlines() or [""])[-1][:120]})
    good=sum(x["rejected"] for x in res); (A/"PRI_TAMPER_RESULTS.json").write_text(json.dumps({"schema":"cain42.pri.tamper.v1","count":len(res),"rejected":good,"results":res},indent=1))
    print(json.dumps({"rejected":good,"count":len(res),"failed":[x["mutation"] for x in res if not x["rejected"]]},indent=1)); return 0 if good==len(res) else 1
if __name__=="__main__": sys.exit(main())
