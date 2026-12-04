#!/usr/bin/env python3
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/'artifacts/e188-v/bundle'; A=ROOT/'artifacts/e188-v'; PRIV=Path('/root/.cain-e188')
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
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    k=serialization.load_pem_private_key((PRIV/'e188_signing_key.pem').read_bytes(),password=None)
    return k
def resign(d):
    man=json.loads((d/'E188_MANIFEST.json').read_text())
    files=sorted(p for p in d.rglob('*') if p.is_file() and p.name not in ('E188_MANIFEST.json','E188_SIGNED_BODY.json','E188_VERIFICATION_RESULTS.json','PUBLICATION.json','E188_OMEGA_SEAL.json','E188_TAMPER_RESULTS.json') and '__pycache__' not in p.parts and p.suffix!='.pyc')
    man['files']={str(p.relative_to(d)):sha(p.read_bytes()) for p in files}; man['merkle_root']=merkle(files)
    k=key(); body={x:y for x,y in man.items() if x!='signature'}; man['signature']=k.sign(canon(body)).hex(); (d/'E188_MANIFEST.json').write_text(json.dumps(man,indent=1))
def run(d):
    r=subprocess.run([sys.executable,'-I',str(d/'verify_e188_offline.py'),str(d)],capture_output=True,text=True)
    lines=(r.stdout+r.stderr).strip().splitlines(); return r.returncode,lines[-1] if lines else ''
def fx(n,m,rs=False):
    td=Path(tempfile.mkdtemp(prefix='e188tamper')); d=td/'b'; shutil.copytree(B,d); m(d)
    if rs: resign(d)
    rc,last=run(d); shutil.rmtree(td,ignore_errors=True); return {'fixture':n,'rejected':rc!=0,'resigned':rs,'returncode':rc,'last':last}
def main():
    def guard(d):
        g=json.loads((d/'E188_CLAIM_GUARD.json').read_text()); g['all_passed']=False; (d/'E188_CLAIM_GUARD.json').write_text(json.dumps(g))
    def browser(d):
        b=json.loads((d/'E188_BROWSER_VERIFIER_RESULTS.json').read_text()); b['all_ok']=False; (d/'E188_BROWSER_VERIFIER_RESULTS.json').write_text(json.dumps(b))
    def curve(d):
        b=json.loads((d/'E188_BROWSER_VERIFIER_RESULTS.json').read_text()); b['strict_curve']=[0,0,0,0,0]; (d/'E188_BROWSER_VERIFIER_RESULTS.json').write_text(json.dumps(b))
    def claims(d):
        c=json.loads((d/'RSI_CLAIMS.json').read_text()); c['claims']=c['claims'][:-1]; (d/'RSI_CLAIMS.json').write_text(json.dumps(c))
    def hit(d):
        g=json.loads((d/'E188_CLAIM_GUARD.json').read_text()); g['forbidden_hits']=[{'surface':'x','forbidden':'AGI: ACHIEVED'}]; (d/'E188_CLAIM_GUARD.json').write_text(json.dumps(g))
    def status(d):
        m=json.loads((d/'E188_MANIFEST.json').read_text()); m['status']='AGI: ACHIEVED'; (d/'E188_MANIFEST.json').write_text(json.dumps(m))
    def sig(d):
        m=json.loads((d/'E188_MANIFEST.json').read_text()); m['signature']='0'*8+m['signature'][8:]; (d/'E188_MANIFEST.json').write_text(json.dumps(m))
    def hh(d):
        m=json.loads((d/'E188_MANIFEST.json').read_text()); k=sorted(m['files'])[0]; m['files'][k]='0'*64; (d/'E188_MANIFEST.json').write_text(json.dumps(m))
    def dele(d): (d/'E188_FINAL_REPORT.md').unlink()
    def add(d): (d/'injected.txt').write_text('x')
    F=[('guard all_passed flipped',guard,True),('browser all_ok flipped',browser,True),('strict curve changed',curve,True),
       ('claims count reduced',claims,True),('forbidden hit injected',hit,True),('status overclaim',status,True),
       ('signature altered',sig,False),('hash altered',hh,False),('file deleted',dele,False),('unlisted file',add,False)]
    res=[fx(n,m,rs) for n,m,rs in F]; out={'schema':'cain42.e188.tamper.v1','fixtures':res,'all_rejected':all(r['rejected'] for r in res),'count':len(res),'resigned_semantic':sum(1 for r in res if r['resigned'])}
    (A/'E188_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1)); shutil.copy2(A/'E188_TAMPER_RESULTS.json',B/'E188_TAMPER_RESULTS.json')
    print(json.dumps({'all_rejected':out['all_rejected'],'count':out['count'],'resigned':out['resigned_semantic']},indent=1)); return 0 if out['all_rejected'] else 1
if __name__=='__main__': sys.exit(main())
