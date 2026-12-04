#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e253/bundle'; PRIV=Path('/root/.cain-e253')
EX={'E253_MANIFEST.json','E253_SIGNED_BODY.json','E253_VERIFICATION_RESULTS.json','MANIFEST.json','MERKLE_ROOT.txt','PUBLICATION.json','E253_OMEGA_SEAL.json','E253_TAMPER_RESULTS.json'}
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(paths):
    leaves=sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    return leaves[0] if leaves else sha(b'')
def resign(d):
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/'e253_signing_key.pem').read_bytes(),password=None)
    m=json.loads((d/'E253_MANIFEST.json').read_text()); m.pop('signature',None)
    fs=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in EX and '__pycache__' not in p.parts)
    m['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in fs}; m['merkle_root']=merkle(fs); m['signature']=k.sign(canon(m)).hex()
    (d/'E253_MANIFEST.json').write_text(json.dumps(m,indent=1)); (d/'MANIFEST.json').write_text(json.dumps(m,indent=1)); (d/'MERKLE_ROOT.txt').write_text(m['merkle_root']+'\n')
def run(d):
    p=subprocess.run([sys.executable,'-I',str(d/'verify_e253_offline.py'),str(d)],capture_output=True,text=True); return p.returncode,(p.stdout+p.stderr).strip()[-180:]
def main():
    out=[]
    def case(n,fn,add=None,resign_it=True):
        d=Path(tempfile.mkdtemp(prefix='e253t-'))/'bundle'; shutil.copytree(B,d); fn(d)
        if add: (d/add[0]).write_text(add[1])
        if resign_it: resign(d)
        rc,tail=run(d); out.append({'fixture':n,'verifier_rc':rc,'rejected':rc!=0,'tail':tail}); shutil.rmtree(d.parent,ignore_errors=True)
    def edit(d,n,fn):
        p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
    case('per_world',lambda d: edit(d,'E253_RUN_REPORT.json',lambda o:o['arms']['final']['sealed_per_world'].__setitem__(0,0.0)))
    case('h1_flipped',lambda d: edit(d,'E253_RUN_REPORT.json',lambda o:o['hypotheses']['H1_cv_gt_G0'].__setitem__('verdict','NOT_SUPPORTED')))
    case('verdict_flipped',lambda d: edit(d,'E253_RUN_REPORT.json',lambda o:o.__setitem__('verdict','SYNTH_RSI_SUPPORTED')))
    case('external_faked',lambda d: edit(d,'E253_EXTERNAL_REVIEW_STATUS.json',lambda o:o.__setitem__('status','OBTAINED')))
    case('checkpoint_tamper',lambda d: (d/'checkpoints/gen1/candidates.json').write_text('[]'))
    case('unlisted',lambda d:None,add=('EXTRA.txt','x'),resign_it=False)
    case('engine_source',lambda d:None,add=('policies.py','# source\n'))
    d=Path(tempfile.mkdtemp(prefix='e253c-'))/'bundle'; shutil.copytree(B,d); rc,tail=run(d); ctrl={'fixture':'control','verifier_rc':rc,'passed':rc==0,'tail':tail}; shutil.rmtree(d.parent,ignore_errors=True)
    ok=all(x['rejected'] for x in out) and ctrl['passed']
    res={'schema':'cain42.e253.tamper.v1','count':len(out),'all_rejected':ok,'control':ctrl,'fixtures':out}; (ROOT/'artifacts/e253/E253_TAMPER_RESULTS.json').write_text(json.dumps(res,indent=1)); print(json.dumps(res,indent=1)); return 0 if ok else 1
if __name__=='__main__': sys.exit(main())
