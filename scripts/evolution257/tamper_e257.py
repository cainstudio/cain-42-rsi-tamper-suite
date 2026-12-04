#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e257/bundle'; PRIV=Path('/root/.cain-e257')
EX={'E257_MANIFEST.json','E257_SIGNED_BODY.json','E257_VERIFICATION_RESULTS.json','MANIFEST.json','MERKLE_ROOT.txt','PUBLICATION.json','E257_OMEGA_SEAL.json','E257_TAMPER_RESULTS.json'}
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
    k=serialization.load_pem_private_key((PRIV/'e257_signing_key.pem').read_bytes(),password=None)
    m=json.loads((d/'E257_MANIFEST.json').read_text()); m.pop('signature',None)
    fs=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in EX and '__pycache__' not in p.parts)
    m['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in fs}; m['merkle_root']=merkle(fs); m['signature']=k.sign(canon(m)).hex()
    (d/'E257_MANIFEST.json').write_text(json.dumps(m,indent=1)); (d/'MANIFEST.json').write_text(json.dumps(m,indent=1)); (d/'MERKLE_ROOT.txt').write_text(m['merkle_root']+'\n')
def run(d):
    p=subprocess.run([sys.executable,'-I',str(d/'verify_e257_offline.py'),str(d)],capture_output=True,text=True); return p.returncode,(p.stdout+p.stderr).strip()[-180:]
def main():
    out=[]
    def case(n,fn,add=None,resign_it=True):
        d=Path(tempfile.mkdtemp(prefix='e257t-'))/'bundle'; shutil.copytree(B,d); fn(d)
        if add: (d/add[0]).write_text(add[1])
        if resign_it: resign(d)
        rc,tail=run(d); out.append({'fixture':n,'verifier_rc':rc,'rejected':rc!=0,'tail':tail}); shutil.rmtree(d.parent,ignore_errors=True)
    def edit(d,n,fn):
        p=d/n; o=json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o,indent=1))
    case('sealed_row',lambda d: edit(d,'E257_SEALED_ROWS.json',lambda o:o['rows']['salt0'].__setitem__(sorted(o['rows']['salt0'])[0],[1.0]*400)))
    case('h1_flipped',lambda d: edit(d,'E257_RUN_REPORT.json',lambda o:o['hypotheses']['H1_unbiased_gt_naive'].__setitem__('verdict','NOT_SUPPORTED' if o['hypotheses']['H1_unbiased_gt_naive']['verdict']=='SUPPORTED' else 'SUPPORTED')))
    case('verdict_flipped',lambda d: edit(d,'E257_RUN_REPORT.json',lambda o:o.__setitem__('verdict','UNBIASED_ACCEPTANCE_SUPPORTED' if o['verdict']!='UNBIASED_ACCEPTANCE_SUPPORTED' else 'NOT_SUPPORTED')))
    case('decision_flipped',lambda d: edit(d,'checkpoints/salt0/UNBIASED/L0/gen1.json',lambda o:o.__setitem__('promote',not o['promote'])))
    case('checkpoint_chain',lambda d: edit(d,'checkpoints/salt0/NAIVE/L3/gen4.json',lambda o:o.__setitem__('prev','0'*64)))
    case('champion_swapped',lambda d: edit(d,'E257_RUN_REPORT.json',lambda o:o['champions']['salt0/UNBIASED/L1'].__setitem__(-1,o['champions']['salt0/NAIVE/L1'][-1])))
    case('external_faked',lambda d: edit(d,'E257_EXTERNAL_REVIEW_STATUS.json',lambda o:o.__setitem__('status','OBTAINED')))
    case('salt_swapped',lambda d: edit(d,'E257_SALTS_REVEALED.json',lambda o:o['sealed'].__setitem__(0,'00'*32)))
    case('unlisted',lambda d:None,add=('EXTRA.txt','x'),resign_it=False)
    case('engine_source',lambda d:None,add=('engine.py','# source\n'))
    case('false_promotion_count',lambda d: edit(d,'E257_RUN_REPORT.json',lambda o:o['hypotheses']['H3_fewer_false_than_naive']['UNBIASED'].__setitem__('false',0)))
    case('unsigned_edit',lambda d: edit(d,'E257_RUN_REPORT.json',lambda o:o.__setitem__('status','AGI ACHIEVED')),resign_it=False)
    d=Path(tempfile.mkdtemp(prefix='e257c-'))/'bundle'; shutil.copytree(B,d); rc,tail=run(d); ctrl={'fixture':'control','verifier_rc':rc,'passed':rc==0,'tail':tail}; shutil.rmtree(d.parent,ignore_errors=True)
    ok=all(x['rejected'] for x in out) and ctrl['passed']
    res={'schema':'cain42.e257.tamper.v1','count':len(out),'all_rejected':ok,'control':ctrl,'fixtures':out}; (ROOT/'artifacts/e257/E257_TAMPER_RESULTS.json').write_text(json.dumps(res,indent=1)); print(json.dumps(res,indent=1)); return 0 if ok else 1
if __name__=='__main__': sys.exit(main())
