#!/usr/bin/env python3
"""E318 tamper suite."""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; A=ROOT/"artifacts/e318"; B=A/"bundle"
PRIV=Path("/root/.cain-e318"); WORK=Path("/tmp/e318-tamper")
EX={"E318_MANIFEST.json","E318_SIGNED_BODY.json","E318_VERIFICATION_RESULTS.json","MANIFEST.json",
    "MERKLE_ROOT.txt","PUBLICATION.json","E318_OMEGA_SEAL.json","E318_TAMPER_RESULTS.json",
    "E318_ACCEPTANCE_REGISTRY.json"}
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
    k=serialization.load_pem_private_key((PRIV/"e318_signing_key.pem").read_bytes(),password=None)
    man=json.loads((d/"E318_MANIFEST.json").read_text()); man.pop("signature",None)
    files=sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"]={str(x.relative_to(d)):sha(x.read_bytes()) for x in files}
    man["merkle_root"]=merkle(files)
    (d/"E318_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"]=k.sign(canon(man)).hex()
    (d/"E318_MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MANIFEST.json").write_text(json.dumps(man,indent=1))
    (d/"MERKLE_ROOT.txt").write_text(man["merkle_root"]+"\n")
def cap(r):
    return next(q for q in r["sets"]["primary"]["rows"] if q["available"]>=2 and not all(c["correct"] for c in q["certs"]))
def mutate(d,name):
    if name=="final_report_text": open(d/"E318_FINAL_REPORT.md","a").write("\nTampered.\n")
    elif name=="add_source": (d/"disjoint.py").write_text("print('source leak')\n")
    elif name=="salt":
        s=json.loads((d/"E318_SALT_REVEALED.json").read_text()); s["salts"]["primary"]="00"*32
        (d/"E318_SALT_REVEALED.json").write_text(json.dumps(s))
    elif name=="chain":
        q=d/"checkpoints/claim_chain.json"; c=json.loads(q.read_text()); c["head"]="0"*64; q.write_text(json.dumps(c))
    elif name=="manifest_signature":
        m=json.loads((d/"E318_MANIFEST.json").read_text()); sig=m["signature"]
        m["signature"]=("0" if sig[0]!="0" else "1")+sig[1:]
        (d/"E318_MANIFEST.json").write_text(json.dumps(m))
    elif name=="prereg":
        q=json.loads((d/"E318_PREREGISTRATION.json").read_text()); q["limits"].append("tampered")
        (d/"E318_PREREGISTRATION.json").write_text(json.dumps(q))
    elif name=="verdict_flip":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text())
        r["verdict"]=("NOT_SUPPORTED" if r["verdict"]!="NOT_SUPPORTED" else "DISJOINT_CAP_SUPPORTED")
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
        m=json.loads((d/"E318_MANIFEST.json").read_text()); m["label"]=r["verdict"]
        (d/"E318_MANIFEST.json").write_text(json.dumps(m))
    elif name=="disjoint_idx":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); cap(r)["disjoint"]["idx"]=[0,1,2,3]
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="disjoint_k":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); c=cap(r)["disjoint"]; c["k"]=4; c["tau"]=4; c["denial1"]=0.25
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="full_denial":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); cap(r)["full"]["denial1"]=0.0
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="row":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); cap(r)["certs"][0]["rows"].pop()
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="drop_row":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); r["sets"]["primary"]["rows"].pop()
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    elif name=="headline":
        m=json.loads((d/"E318_MANIFEST.json").read_text()); m["headline"]["fraction_pair"]=0.1
        (d/"E318_MANIFEST.json").write_text(json.dumps(m))
    elif name=="model_calls":
        r=json.loads((d/"E318_RUN_REPORT.json").read_text()); r["resources"]["model_calls"]=5
        (d/"E318_RUN_REPORT.json").write_text(json.dumps(r))
    else: raise ValueError(name)
SIGNED={"verdict_flip","disjoint_idx","disjoint_k","full_denial","row","drop_row","headline","model_calls"}
CASES=["final_report_text","add_source","salt","chain","manifest_signature","prereg","verdict_flip",
       "disjoint_idx","disjoint_k","full_denial","row","drop_row","headline","model_calls"]
def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out=[]
    for name in CASES:
        d=WORK/name; shutil.copytree(B,d); mutate(d,name)
        if name in SIGNED: resign(d)
        r=subprocess.run([sys.executable,"-I",str(d/"verify_e318_offline.py"),str(d)],capture_output=True,text=True)
        rej=r.returncode!=0; first=""
        try:
            j=json.loads((r.stdout.strip().splitlines() or [""])[-1]); first=(j.get("failed") or [{}])[0].get("check","")
        except Exception: pass
        out.append({"case":name,"signed":name in SIGNED,"rejected":rej,"first_failed_check":first,"returncode":r.returncode})
        print(name,"rejected" if rej else "ACCEPTED (BAD)",first,flush=True)
    res={"schema":"cain42.e318.tamper.v1","count":len(out),"rejected":sum(1 for x in out if x["rejected"]),
         "all_rejected":all(x["rejected"] for x in out),"cases":out}
    (A/"E318_TAMPER_RESULTS.json").write_text(json.dumps(res,indent=1))
    print(json.dumps({"rejected":res["rejected"],"count":res["count"]}))
if __name__=="__main__": main()
