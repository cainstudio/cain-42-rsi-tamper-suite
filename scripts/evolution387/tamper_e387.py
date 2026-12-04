#!/usr/bin/env python3
"""Mutate the E387 bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e387"; B = A / "bundle"; VER = "verify_e387_offline.py"
EX = {"E387_MANIFEST.json", "E387_SIGNED_BODY.json", "E387_TAMPER_RESULTS.json", "E387_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E387_OMEGA_SEAL.json"}

def sha(b):
    import hashlib; return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path('/root/.cain-e387')/'e387_signing_key.pem').read_bytes(), password=None)
    m = json.loads((d/'E387_MANIFEST.json').read_text()); m.pop('signature', None)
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
    (d/'E387_MANIFEST.json').write_text(json.dumps(m, indent=1))

def run(d): return subprocess.run([sys.executable,'-I',str(d/VER),str(d)],capture_output=True,text=True)

def main():
    muts=[]
    def add(n,f,t='E387_RUN_REPORT.json'): muts.append((n,f,t))
    add('verdict -> NOT_SUPPORTED', lambda r: r.__setitem__('verdict','NOT_SUPPORTED'))
    add('single fooled 1 -> False', lambda r: r['instances'][0]['policies']['SINGLE']['fooled'].__setitem__('1',False))
    add('MAJ4 fooled 3 -> False', lambda r: r['instances'][1]['policies']['MAJ4']['fooled'].__setitem__('3',False))
    add('MAJ4 Q changed', lambda r: r['instances'][2]['policies']['MAJ4'].__setitem__('Q',2))
    add('ALL4 fooled 4 -> False', lambda r: r['instances'][3]['policies']['ALL4']['fooled'].__setitem__('4',False))
    add('cost changed', lambda r: r['instances'][4]['policies']['MAJ7'].__setitem__('cost',1))
    add('H1 verdict changed', lambda r: r['hypotheses']['H1_single_anchor_is_one_colluder'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H2 verdict changed', lambda r: r['hypotheses']['H2_quorum_boundary'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H3 verdict changed', lambda r: r['hypotheses']['H3_majority_tolerates_q_minus_one'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H6 verdict changed', lambda r: r['hypotheses']['H6_replication'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H8 verdict changed', lambda r: r['hypotheses']['H8_dev_selection'].__setitem__('verdict','NOT_SUPPORTED'))
    add('selection changed', lambda r: r['selection'].__setitem__('selected','ALL10'))
    add('dev changed', lambda r: r['dev_instances'][0]['policies']['MAJ4']['fooled'].__setitem__('1',True))
    add('chain hash changed', lambda r: r['chain'][0].__setitem__('hash','0'*64))
    add('summary changed', lambda r: r['summaries']['all']['MAJ4']['fooled'].__setitem__('3',0.0))
    add('replication verdict changed', lambda r: r.__setitem__('replication_verdict','NOT_SUPPORTED'))
    add('deviation removed', lambda d: d.__setitem__('deviations',[]), 'E387_DEVIATIONS.json')
    add('salt changed', lambda s: s.__setitem__('primary','00'*32), 'E387_SALT_REVEALED.json')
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
        m=json.loads((d/'E387_MANIFEST.json').read_text()); m['headline']['verdict']='NOT_SUPPORTED'; (d/'E387_MANIFEST.json').write_text(json.dumps(m,indent=1))
        r=run(d); results.append({'mutation':'signed headline changed','target':'manifest','rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    out={'schema':'cain42.e387.tamper.v1','count':len(results),'rejected':sum(1 for x in results if x['rejected']),'results':results}
    (A/'E387_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1))
    print(json.dumps({'rejected':out['rejected'],'count':out['count']},indent=1))
    return 0 if out['rejected']==out['count'] else 1

if __name__=='__main__': sys.exit(main())
