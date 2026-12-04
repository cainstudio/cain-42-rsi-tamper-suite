#!/usr/bin/env python3
"""E317 tamper suite."""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e317"; B=A/"bundle"
PRIV=Path("/root/.cain-e317"); WORK=Path("/tmp/e317-tamper")
EX={"E317_MANIFEST.json","E317_SIGNED_BODY.json","E317_VERIFICATION_RESULTS.json","MANIFEST.json",
    "MERKLE_ROOT.txt","PUBLICATION.json","E317_OMEGA_SEAL.json","E317_TAMPER_RESULTS.json",
    "E317_ACCEPTANCE_REGISTRY.json"}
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
    k=serialization.load_pem_private_key((PRIV/"e317_signing_key.pem").read_bytes(),password=None)
    man=json.loads((d/"E317_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    man["merkle_root"]=merkle(files)
    (d/"E317_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"]=k.sign(canon(man)).hex()
    (d/"E317_MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def cap(r):
    return next(q for q in r["sets"]["primary"]["rows"] if q["available"]>=4 and not all(c["correct"] for c in q["certs"]))
def mutate(d,name):
    if name=="final_report_text": open(d/"E317_FINAL_REPORT.md","a").write("\nTampered.\n")
    elif name=="add_source": (d/"family.py").write_text("print('source leak')\n")
    elif name=="salt":
        s=json.loads((d/"E317_SALT_REVEALED.json").read_text()); s["salts"]["primary"]="00"*32
        (d/"E317_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name=="chain":
        p=d/"checkpoints/claim_chain.json"; c=json.loads(p.read_text()); c["head"]="0"*64; p.write_text(json.dumps(c))
    elif name=="manifest_signature":
        m=json.loads((d/"E317_MANIFEST.json").read_text()); sig=m["signature"]
        m["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]
        (d/"E317_MANIFEST.json").write_text(json.dumps(m))
    elif name=="prereg":
        p=json.loads((d/"E317_PREREGISTRATION.json").read_text()); p["limits"].append("tampered")
        (d/"E317_PREREGISTRATION.json").write_text(json.dumps(p))
    elif name=="verdict_flip":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text())
        r["verdict"]=("NOT_SUPPORTED" if r["verdict"]!="NOT_SUPPORTED" else "OVERLAP_GOVERNED_DENIAL_SUPPORTED")
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
        m=json.loads((d/"E317_MANIFEST.json").read_text()); m["label"]=r["verdict"]
        (d/"E317_MANIFEST.json").write_text(json.dumps(m))
    elif name=="row":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); cap(r)["certs"][0]["rows"].pop()
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="tau":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); cap(r)["k"]["4"]["tau"]=4
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="max_cover":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); cap(r)["k"]["4"]["max_cover"]=1
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="denial":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); cap(r)["k"]["4"]["denial"]["1"]["covered"]=1
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="jaccard":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); cap(r)["k"]["4"]["mean_jaccard"]=0.9
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="drop_row":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); r["sets"]["primary"]["rows"].pop()
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="headline":
        m=json.loads((d/"E317_MANIFEST.json").read_text()); m["headline"]["denial_b1_k4"]=0.25
        (d/"E317_MANIFEST.json").write_text(json.dumps(m))
    elif name=="model_calls":
        r=json.loads((d/"E317_RUN_REPORT.json").read_text()); r["resources"]["model_calls"]=5
        (d/"E317_RUN_REPORT.json").write_text(json.dumps(r))
    else: raise ValueError(name)
SIGNED={"verdict_flip","row","tau","max_cover","denial","jaccard","drop_row","headline","model_calls"}
CASES=["final_report_text","add_source","salt","chain","manifest_signature","prereg","verdict_flip",
       "row","tau","max_cover","denial","jaccard","drop_row","headline","model_calls"]
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out=[]
    for name in CASES:
        d=WORK/name; shutil.copytree(B,d); mutate(d,name)
        if name in SIGNED: resign(d)
        r=subprocess.run([sys.executable,"-I",str(d/"verify_e317_offline.py"),str(d)],capture_output=True,text=True)
        rej=r.returncode!=0; first=""
        try:
            j=json.loads((r.stdout.strip().splitlines() or [""])[-1]); first=(j.get("failed") or [{}])[0].get("check","")
        except Exception: pass
        out.append({"case":name,"signed":name in SIGNED,"rejected":rej,"first_failed_check":first,"returncode":r.returncode})
        print(name,"rejected" if rej else "ACCEPTED (BAD)",first,flush=True)
    res={"schema":"cain42.e317.tamper.v1","count":len(out),"rejected":sum(1 for x in out if x["rejected"]),
         "all_rejected":all(x["rejected"] for x in out),"cases":out}
    (A/"E317_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1))
    print(json.dumps({"rejected":res["rejected"],"count":res["count"]}))
if __name__=="__main__": main()
