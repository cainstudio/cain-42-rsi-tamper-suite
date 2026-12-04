#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e201/bundle'; A=ROOT/'artifacts/e201'; PRIV=Path('/root/.cain-e201')
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(paths):
    leaves=sorted(sha(p.read_bytes()) for p in paths)
    if not leaves: return sha(b'')
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    return leaves[0]
def key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key((PRIV/'e201_signing_key.pem').read_bytes(),password=None)
def resign(d):
    man=json.loads((d/'E201_MANIFEST.json').read_text())
    files=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in ('E201_MANIFEST.json','E201_SIGNED_BODY.json','E201_VERIFICATION_RESULTS.json','PUBLICATION.json','E201_OMEGA_SEAL.json','E201_RUN_REPORT_ORIGINAL.json','E201_TAMPER_RESULTS.json') and '__pycache__' not in p.parts)
    man['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in files}; man['merkle_root']=merkle(files)
    k=key(); body={x:y for x,y in man.items() if x!='signature'}; man['signature']=k.sign(canon(body)).hex(); (d/'E201_MANIFEST.json').write_text(json.dumps(man,indent=1))
def run(d):
    r=subprocess.run([sys.executable,'-I',str(d/'verify_e201_offline.py'),str(d)],capture_output=True,text=True)
    lines=(r.stdout+r.stderr).strip().splitlines(); return r.returncode,lines[-1] if lines else ''
def fx(n,m,rs=False):
    td=Path(tempfile.mkdtemp(prefix='e201tamper')); d=td/'b'; shutil.copytree(B,d); m(d)
    if rs: resign(d)
    rc,last=run(d); shutil.rmtree(td,ignore_errors=True); return {'fixture':n,'rejected':rc!=0,'resigned':rs,'last':last}
def main():
    def status(d):
        m=json.loads((d/'E201_MANIFEST.json').read_text()); m['status']='AGI: ACHIEVED'; (d/'E201_MANIFEST.json').write_text(json.dumps(m))
    def pooled(d):
        r=json.loads((d/'E201_RUN_REPORT.json').read_text()); r['pooled_steps'][0]['child_only']=999; (d/'E201_RUN_REPORT.json').write_text(json.dumps(r))
    def depth(d):
        r=json.loads((d/'E201_RUN_REPORT.json').read_text()); r['controls']['final_vs_depth4']['parent_only']=0; (d/'E201_RUN_REPORT.json').write_text(json.dumps(r))
    def verdict(d):
        r=json.loads((d/'E201_RUN_REPORT.json').read_text()); r['verdict']='PROGRAM_DISJOINT_COMPOUNDING_SUPPORTED'; (d/'E201_RUN_REPORT.json').write_text(json.dumps(r))
    def tasks(d):
        t=json.loads((d/'E201_SEALED_TASKS.json').read_text()); t['sealed']['A']=t['sealed']['A'][:-1]; (d/'E201_SEALED_TASKS.json').write_text(json.dumps(t))
    def sig(d):
        m=json.loads((d/'E201_MANIFEST.json').read_text()); m['signature']='0'*8+m['signature'][8:]; (d/'E201_MANIFEST.json').write_text(json.dumps(m))
    def hh(d):
        m=json.loads((d/'E201_MANIFEST.json').read_text()); k=sorted(m['files'])[0]; m['files'][k]='0'*64; (d/'E201_MANIFEST.json').write_text(json.dumps(m))
    def dele(d): (d/'E201_FINAL_REPORT.md').unlink()
    def add(d): (d/'injected.txt').write_text('x')
    F=[('status overclaim',status,True),('pooled changed',pooled,True),('depth4 control changed',depth,True),('verdict changed',verdict,True),('task removed',tasks,True),('signature altered',sig,False),('hash altered',hh,False),('file deleted',dele,False),('unlisted file',add,False)]
    res=[fx(n,m,rs) for n,m,rs in F]; out={'schema':'cain42.e201.tamper.v1','fixtures':res,'all_rejected':all(r['rejected'] for r in res),'count':len(res)}
    (A/'E201_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1)); shutil.copy2(A/'E201_TAMPER_RESULTS.json',B/'E201_TAMPER_RESULTS.json')
    print(json.dumps({'all_rejected':out['all_rejected'],'count':out['count']},indent=1)); return 0 if out['all_rejected'] else 1
if __name__=='__main__': sys.exit(main())
