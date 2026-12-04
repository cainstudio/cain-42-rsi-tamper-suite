#!/usr/bin/env python3
"""Mutate the E385 bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e385"; B = A / "bundle"; VER = "verify_e385_offline.py"
EX = {"E385_MANIFEST.json", "E385_SIGNED_BODY.json", "E385_TAMPER_RESULTS.json", "E385_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E385_OMEGA_SEAL.json"}

def sha(b):
    import hashlib; return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path('/root/.cain-e385')/'e385_signing_key.pem').read_bytes(), password=None)
    m = json.loads((d/'E385_MANIFEST.json').read_text()); m.pop('signature', None)
    files = sorted(x for x in d.rglob('*') if x.is_file() and str(x.relative_to(d)) not in EX
                   and '__pycache__' not in x.parts and not x.name.endswith(('-wal','-shm')))
    m['files'] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    leaves = sorted(sha(x.read_bytes()) for x in files)
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i]+leaves[i+1]).encode()) for i in range(0,len(leaves),2)]
    m['merkle_root'] = leaves[0] if leaves else sha(b'')
    (d/'MERKLE_ROOT.txt').write_text(m['merkle_root']+'\n')
    m['signature'] = k.sign(canon(m)).hex()
    (d/'E385_MANIFEST.json').write_text(json.dumps(m, indent=1))

def run(d): return subprocess.run([sys.executable,'-I',str(d/VER),str(d)],capture_output=True,text=True)

def main():
    muts=[]
    def add(n,f,t='E385_RUN_REPORT.json'): muts.append((n,f,t))
    add('verdict -> NOT_SUPPORTED', lambda r: r.__setitem__('verdict','NOT_SUPPORTED'))
    add('optimistic A4 accepted -> False', lambda r: r['instances'][0]['intervals']['4']['OPTIMISTIC'].__setitem__('accepted',False))
    add('prefix A4 hidden -> 0', lambda r: r['instances'][1]['intervals']['4']['PREFIX'].__setitem__('hidden',0))
    add('window A8 -> 4', lambda r: r['instances'][2]['intervals']['8'].__setitem__('window',4))
    add('every-write window -> 1', lambda r: r['instances'][3]['every_write'].__setitem__('window',1))
    add('every-write accepted -> True', lambda r: r['instances'][4]['every_write'].__setitem__('accepted',True))
    add('anchors changed', lambda r: r['instances'][5]['intervals']['4'].__setitem__('anchors',1))
    add('H1 verdict changed', lambda r: r['hypotheses']['H1_optimistic_accepts_the_window'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H3 verdict changed', lambda r: r['hypotheses']['H3_anchor_every_write_closes_it'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H5 verdict changed', lambda r: r['hypotheses']['H5_replication'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H8 verdict changed', lambda r: r['hypotheses']['H8_dev_selection'].__setitem__('verdict','NOT_SUPPORTED'))
    add('selection changed', lambda r: r['selection'].__setitem__('selected','PREFIX_A8'))
    add('dev changed', lambda r: r['dev_instances'][0]['intervals']['4']['PREFIX'].__setitem__('hidden',9))
    add('chain hash changed', lambda r: r['chain'][0].__setitem__('hash','0'*64))
    add('summary changed', lambda r: r['summaries']['all']['4']['PREFIX'].__setitem__('hidden',9.0))
    add('replication verdict changed', lambda r: r.__setitem__('replication_verdict','NOT_SUPPORTED'))
    add('deviation added', lambda d: d.__setitem__('deviations',[{'id':'DX'}]), 'E385_DEVIATIONS.json')
    add('salt changed', lambda s: s.__setitem__('primary','00'*32), 'E385_SALT_REVEALED.json')
    results=[]
    for name, fn, target in muts:
        with tempfile.TemporaryDirectory() as td:
            d=Path(td)/'b'; shutil.copytree(B,d)
            o=json.loads((d/target).read_text()); fn(o); (d/target).write_text(json.dumps(o,indent=1,ensure_ascii=False))
            resign(d); r=run(d)
            results.append({'mutation':name,'target':target,'rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/'b'; shutil.copytree(B,d); resign(d); (d/'INJECTED.md').write_text('fabricated\n'); r=run(d)
        results.append({'mutation':'extra unlisted file','target':'*','rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)/'b'; shutil.copytree(B,d)
        m=json.loads((d/'E385_MANIFEST.json').read_text()); m['headline']['verdict']='NOT_SUPPORTED'; (d/'E385_MANIFEST.json').write_text(json.dumps(m,indent=1))
        r=run(d); results.append({'mutation':'signed headline changed','target':'manifest','rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    out={'schema':'cain42.e385.tamper.v1','count':len(results),'rejected':sum(1 for x in results if x['rejected']),'results':results}
    (A/'E385_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1))
    print(json.dumps({'rejected':out['rejected'],'count':out['count']},indent=1))
    return 0 if out['rejected']==out['count'] else 1

if __name__=='__main__': sys.exit(main())
