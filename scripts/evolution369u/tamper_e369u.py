import json,shutil,subprocess,sys,tempfile,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e369u"; B=A/"bundle"; VER="verify_e369u_offline.py"
def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((Path("/root/.cain-e369u")/"e369u_signing_key.pem").read_bytes(),password=None)
    m=json.loads((d/"E369U_MANIFEST.json").read_text()); m.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in {"E369U_MANIFEST.json","E369U_SIGNED_BODY.json","E369U_VERIFICATION_RESULTS.json","E369U_TAMPER_RESULTS.json","MANIFEST.json","MERKLE_ROOT.txt","PUBLICATION.json","E369U_OMEGA_SEAL.json"} and "__pycache__" not in x.parts)
    m["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    leaves=sorted(sha(x.read_bytes()) for x in files)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    m["merkle_root"]=leaves[0]; (d/"MERKLE_ROOT.txt").write_text(m["merkle_root"]+"\n"); m["signature"]=k.sign(canon(m)).hex(); (d/"E369U_MANIFEST.json").write_text(json.dumps(m,indent=1))
def run(d): return subprocess.run([sys.executable,"-I",str(d/VER),str(d)],capture_output=True,text=True)
muts=[("verdict",lambda r:r.__setitem__("verdict","NOT_SUPPORTED")),
("permanent",lambda r:r["episodes"][0]["policies"]["PERMANENT"].__setitem__("wrong_uses",49)),
("comp inside",lambda r:next(e for e in r["episodes"] if e["drift"]=="INSIDE")["policies"]["COMPLEMENT_ONLY"].__setitem__("wrong_uses",0)),
("e outside",lambda r:next(e for e in r["episodes"] if e["drift"]=="OUTSIDE")["policies"]["E_ONLY"].__setitem__("wrong_uses",0)),
("union det",lambda r:next(e for e in r["episodes"] if e["drift"]=="OUTSIDE")["policies"]["UNION"].__setitem__("detection_use",10)),
("H3",lambda r:r["hypotheses"]["H3_union_covers_both"].__setitem__("verdict","NOT_SUPPORTED")),
("H6",lambda r:r["hypotheses"]["H6_replication"].__setitem__("verdict","NOT_SUPPORTED")),
("chain",lambda r:r["chain"][0].__setitem__("hash","0"*64)),
("summary inside",lambda r:r["summaries"]["all"]["by_drift"]["INSIDE"]["wrong_uses_mean"].__setitem__("COMPLEMENT_ONLY",0)),
("E change",lambda r:r["episodes"][2].__setitem__("E",[])),
("replication",lambda r:r.__setitem__("replication_verdict","NOT_SUPPORTED")),
("salt",lambda r:None)]
out=[]
for name,fn in muts:
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/"b"; shutil.copytree(B,d); rep=json.loads((d/"E369U_RUN_REPORT.json").read_text()); fn(rep); (d/"E369U_RUN_REPORT.json").write_text(json.dumps(rep,indent=1))
        if name=="salt":
            s=json.loads((d/"E369U_SALT_REVEALED.json").read_text()); s["primary"]="00"*32; (d/"E369U_SALT_REVEALED.json").write_text(json.dumps(s,indent=1))
        resign(d); rr=run(d); out.append({"mutation":name,"rejected":rr.returncode!=0})
with tempfile.TemporaryDirectory() as td:
    d=Path(td)/"b"; shutil.copytree(B,d); m=json.loads((d/"E369U_MANIFEST.json").read_text()); m["headline"]["verdict"]="X"; (d/"E369U_MANIFEST.json").write_text(json.dumps(m,indent=1)); rr=run(d); out.append({"mutation":"signed headline","rejected":rr.returncode!=0})
res={"schema":"cain42.e369u.tamper.v1","count":len(out),"rejected":sum(x["rejected"] for x in out),"results":out}; (A/"E369U_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1)); print(json.dumps({"rejected":res["rejected"],"count":res["count"],"accepted":[x["mutation"] for x in out if not x["rejected"]]},indent=1)); sys.exit(0 if res["rejected"]==res["count"] else 1)
