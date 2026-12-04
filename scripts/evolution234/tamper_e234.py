#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e234/bundle'; A=ROOT/'artifacts/e234'; PRIV=Path('/root/.cain-e234')
SKIP={'E234_MANIFEST.json','E234_SIGNED_BODY.json','E234_VERIFICATION_RESULTS.json','PUBLICATION.json','E234_OMEGA_SEAL.json','E234_TAMPER_RESULTS.json'}
def canon(o): return json.dumps(o,sort_keys=True,separators=(',',':')).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def merkle(paths):
    leaves=sorted(sha(p.read_bytes()) for p in paths)
    if not leaves: return sha(b'')
    while len(leaves)>1:
        if len(leaves)%2: leaves.append(leaves[-1])
        leaves=[sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    return leaves[0]
def resign(d):
    from cryptography.hazmat.primitives import serialization
    man=json.loads((d/'E234_MANIFEST.json').read_text()); files=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in SKIP and '__pycache__' not in p.parts)
    man['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in files}; man['merkle_root']=merkle(files)
    k=serialization.load_pem_private_key((PRIV/'e234_signing_key.pem').read_bytes(),password=None); body={x:y for x,y in man.items() if x!='signature'}; man['signature']=k.sign(canon(body)).hex(); (d/'E234_MANIFEST.json').write_text(json.dumps(man,indent=1))
def run(d):
    r=subprocess.run([sys.executable,'-I',str(d/'verify_e234_offline.py'),str(d)],capture_output=True,text=True); lines=(r.stdout+r.stderr).strip().splitlines(); fails=[l[5:] for l in lines if l.startswith('FAIL ')]; return r.returncode,(fails[0] if fails else (lines[-1] if lines else ''))
def fx(n,m,rs=False):
    td=Path(tempfile.mkdtemp()); d=td/'b'; shutil.copytree(B,d); m(d)
    if rs: resign(d)
    rc,why=run(d); shutil.rmtree(td,ignore_errors=True); return {'fixture':n,'rejected':rc!=0,'resigned':rs,'reason':why[:160]}
def main():
    def status(d):
        x=json.loads((d/'E234_MANIFEST.json').read_text()); x['status']='AGI: ACHIEVED'; (d/'E234_MANIFEST.json').write_text(json.dumps(x))
    def verdict(d):
        x=json.loads((d/'E234_RUN_REPORT.json').read_text()); x['verdict']='NON_IDENTITY_TRANSFER_SUPPORTED'; (d/'E234_RUN_REPORT.json').write_text(json.dumps(x))
    def h1(d):
        x=json.loads((d/'E234_RUN_REPORT.json').read_text()); x['experiments']['nonidentity_main']['H1_aligned_vs_identity']['child_only']=99; (d/'E234_RUN_REPORT.json').write_text(json.dumps(x))
    def arm(d):
        x=json.loads((d/'E234_RUN_REPORT.json').read_text()); x['experiments']['nonidentity_main']['arms']['aligned']['solved'].append(39); (d/'E234_RUN_REPORT.json').write_text(json.dumps(x))
    def gov(d):
        x=json.loads((d/'E234_GOVERNANCE.json').read_text()); x['tests']=x['tests'][:5]; (d/'E234_GOVERNANCE.json').write_text(json.dumps(x))
    def mech(d):
        x=json.loads((d/'E234_RUN_REPORT.json').read_text()); x['experiments']['mechanism_selection']['M3_rejected']=False; (d/'E234_RUN_REPORT.json').write_text(json.dumps(x))
    def task(d):
        x=json.loads((d/'E234_TASKS.json').read_text()); x['tasks']['main']['target']=x['tasks']['main']['target'][:-1]; (d/'E234_TASKS.json').write_text(json.dumps(x))
    def sig(d):
        x=json.loads((d/'E234_MANIFEST.json').read_text()); x['signature']='0'*8+x['signature'][8:]; (d/'E234_MANIFEST.json').write_text(json.dumps(x))
    def hh(d):
        x=json.loads((d/'E234_MANIFEST.json').read_text()); k=sorted(x['files'])[0]; x['files'][k]='0'*64; (d/'E234_MANIFEST.json').write_text(json.dumps(x))
    def dele(d): (d/'E234_FINAL_REPORT.md').unlink()
    def add(d): (d/'injected.txt').write_text('x')
    def engine(d): (d/'engine.py').write_text('# source\n')
    F=[('status overclaim',status,True),('verdict flipped',verdict,True),('H1 changed',h1,True),('aligned set enlarged',arm,True),('governance tests removed',gov,True),('M3 rejection removed',mech,True),('task removed',task,True),('engine injected',engine,True),('signature altered',sig,False),('hash altered',hh,False),('file deleted',dele,False),('unlisted file',add,False)]
    res=[fx(n,m,rs) for n,m,rs in F]; out={'schema':'cain42.e234.tamper.v1','generated_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'fixtures':res,'all_rejected':all(x['rejected'] for x in res),'count':len(res)}
    (A/'E234_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1)); print(json.dumps({'all_rejected':out['all_rejected'],'count':out['count'],'failed':[x for x in res if not x['rejected']]},indent=1)); return 0 if out['all_rejected'] else 1
if __name__=='__main__': sys.exit(main())
