#!/usr/bin/env python3
import hashlib,json,shutil,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e235/bundle'; A=ROOT/'artifacts/e235'; PRIV=Path('/root/.cain-e235')
SKIP={'E235_MANIFEST.json','E235_SIGNED_BODY.json','E235_VERIFICATION_RESULTS.json','PUBLICATION.json','E235_OMEGA_SEAL.json','E235_TAMPER_RESULTS.json'}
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
    man=json.loads((d/'E235_MANIFEST.json').read_text()); files=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in SKIP and '__pycache__' not in p.parts)
    man['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in files}; man['merkle_root']=merkle(files)
    k=serialization.load_pem_private_key((PRIV/'e235_signing_key.pem').read_bytes(),password=None); body={x:y for x,y in man.items() if x!='signature'}; man['signature']=k.sign(canon(body)).hex(); (d/'E235_MANIFEST.json').write_text(json.dumps(man,indent=1))
def run(d):
    r=subprocess.run([sys.executable,'-I',str(d/'verify_e235_offline.py'),str(d)],capture_output=True,text=True); lines=(r.stdout+r.stderr).strip().splitlines(); fails=[l[5:] for l in lines if l.startswith('FAIL ')]; return r.returncode,(fails[0] if fails else (lines[-1] if lines else ''))
def fx(n,m,rs=False):
    td=Path(tempfile.mkdtemp()); d=td/'b'; shutil.copytree(B,d); m(d)
    if rs: resign(d)
    rc,why=run(d); shutil.rmtree(td,ignore_errors=True); return {'fixture':n,'rejected':rc!=0,'resigned':rs,'reason':why[:160]}
def main():
    def status(d):
        x=json.loads((d/'E235_MANIFEST.json').read_text()); x['status']='AGI: ACHIEVED'; (d/'E235_MANIFEST.json').write_text(json.dumps(x))
    def verdict(d):
        x=json.loads((d/'E235_RUN_REPORT.json').read_text()); x['verdict']='COVERAGE_MATCHED_NONIDENTITY_SUPPORTED' if x['verdict']!='COVERAGE_MATCHED_NONIDENTITY_SUPPORTED' else 'NOT_SUPPORTED'; (d/'E235_RUN_REPORT.json').write_text(json.dumps(x))
    def h1(d):
        x=json.loads((d/'E235_RUN_REPORT.json').read_text()); x['experiments']['coverage_main']['H1_aligned_vs_identity']['child_only']=99; (d/'E235_RUN_REPORT.json').write_text(json.dumps(x))
    def arm(d):
        x=json.loads((d/'E235_RUN_REPORT.json').read_text()); s=x['experiments']['coverage_main']['arms']['aligned']['solved']; s.append(max(s+[0])+1000); (d/'E235_RUN_REPORT.json').write_text(json.dumps(x))
    def gov(d):
        x=json.loads((d/'E235_GOVERNANCE.json').read_text()); x['tests']=x['tests'][:5]; (d/'E235_GOVERNANCE.json').write_text(json.dumps(x))
    def cov(d):
        x=json.loads((d/'E235_RUN_REPORT.json').read_text()); c=x['experiments']['coverage_main']['coverage']; c['covered']=c['shared_chunks']+1; (d/'E235_RUN_REPORT.json').write_text(json.dumps(x))
    def hosted(d):
        x=json.loads((d/'E235_RUN_REPORT.json').read_text()); h=x['experiments']['hosted_probe']; h['hosted_stage']='BLOCKED' if h['hosted_stage']=='PASS' else 'PASS'; (d/'E235_RUN_REPORT.json').write_text(json.dumps(x))
    def salt(d):
        x=json.loads((d/'E235_SALTS_REVEALED.json').read_text()); k=sorted(x['salts'])[0]; v=x['salts'][k]; x['salts'][k]=('0' if v[0]!='0' else '1')+v[1:]; (d/'E235_SALTS_REVEALED.json').write_text(json.dumps(x))
    def dev(d):
        x=json.loads((d/'E235_DEVIATIONS.json').read_text()); x['deviations']=[]; (d/'E235_DEVIATIONS.json').write_text(json.dumps(x))
    def task(d):
        x=json.loads((d/'E235_TASKS.json').read_text()); x['tasks']['main']['target']=x['tasks']['main']['target'][:-1]; (d/'E235_TASKS.json').write_text(json.dumps(x))
    def sig(d):
        x=json.loads((d/'E235_MANIFEST.json').read_text()); x['signature']='0'*8+x['signature'][8:]; (d/'E235_MANIFEST.json').write_text(json.dumps(x))
    def hh(d):
        x=json.loads((d/'E235_MANIFEST.json').read_text()); k=sorted(x['files'])[0]; x['files'][k]='0'*64; (d/'E235_MANIFEST.json').write_text(json.dumps(x))
    def dele(d): (d/'E235_FINAL_REPORT.md').unlink()
    def add(d): (d/'injected.txt').write_text('x')
    def engine(d): (d/'engine.py').write_text('# source\n')
    F=[('status overclaim',status,True),('verdict flipped',verdict,True),('H1 changed',h1,True),('aligned set enlarged',arm,True),('governance tests removed',gov,True),('coverage inflated',cov,True),('hosted verdict flipped',hosted,True),('salt altered',salt,True),('deviations removed',dev,True),('task removed',task,True),('engine injected',engine,True),('signature altered',sig,False),('hash altered',hh,False),('file deleted',dele,False),('unlisted file',add,False)]
    res=[fx(n,m,rs) for n,m,rs in F]; out={'schema':'cain42.e235.tamper.v1','generated_at':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'fixtures':res,'all_rejected':all(x['rejected'] for x in res),'count':len(res)}
    (A/'E235_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1)); print(json.dumps({'all_rejected':out['all_rejected'],'count':out['count'],'failed':[x for x in res if not x['rejected']]},indent=1)); return 0 if out['all_rejected'] else 1
if __name__=='__main__': sys.exit(main())
