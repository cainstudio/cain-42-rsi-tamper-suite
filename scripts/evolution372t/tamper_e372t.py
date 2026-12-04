#!/usr/bin/env python3
"""Mutate the E372-T bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e372t"; B = A / "bundle"; VER = "verify_e372t_offline.py"
EX = {"E372T_MANIFEST.json", "E372T_SIGNED_BODY.json", "E372T_TAMPER_RESULTS.json", "E372T_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E372T_OMEGA_SEAL.json"}

def sha(b):
    import hashlib; return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path('/root/.cain-e372t')/'e372t_signing_key.pem').read_bytes(), password=None)
    m = json.loads((d/'E372T_MANIFEST.json').read_text()); m.pop('signature', None)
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
    (d/'E372T_MANIFEST.json').write_text(json.dumps(m, indent=1))

def run(d): return subprocess.run([sys.executable,'-I',str(d/VER),str(d)],capture_output=True,text=True)

def main():
    muts=[]
    def add(n,f,t='E372T_RUN_REPORT.json'): muts.append((n,f,t))
    add('verdict -> NOT_SUPPORTED', lambda r: r.__setitem__('verdict','NOT_SUPPORTED'))
    add('W1 timed caught -> 1', lambda r: r['instances'][0]['arms']['W1']['SWEEP_TIMED'].__setitem__('caught_rate',1.0))
    add('W5 timed wrong -> 4', lambda r: r['instances'][1]['arms']['W5']['SWEEP_TIMED'].__setitem__('mean_wrong',4.0))
    add('secret W5 -> 0.99', lambda r: r['instances'][2]['arms']['W5']['SECRET_SWEEP'].__setitem__('caught_rate',0.99))
    add('lease W5 -> 0.99', lambda r: r['instances'][3]['arms']['W5']['LEASE32'].__setitem__('caught_rate',0.99))
    add('targeted cost -> 32', lambda r: r['instances'][4]['arms']['W1']['TARGETED'].__setitem__('cost',32.0))
    add('full cost -> 1', lambda r: r['instances'][5]['arms']['W1']['FULL'].__setitem__('cost',1.0))
    add('bracket lo changed', lambda r: r['instances'][6]['bracket']['W1'].__setitem__('lo',0.0))
    add('lease bracket changed', lambda r: r['instances'][7]['lease_bracket']['W5'].__setitem__('lo',0.0))
    add('K changed', lambda r: r['instances'][8].__setitem__('K',7))
    add('p_sweep changed', lambda r: r['instances'][9].__setitem__('p_sweep',0.5))
    add('H1 verdict changed', lambda r: r['hypotheses']['H1_timed_sweep_is_blind'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H3 verdict changed', lambda r: r['hypotheses']['H3_secret_sweep_without_replacement'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H6 verdict changed', lambda r: r['hypotheses']['H6_replication'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H8 verdict changed', lambda r: r['hypotheses']['H8_dev_selection'].__setitem__('verdict','NOT_SUPPORTED'))
    add('selection changed', lambda r: r['selection'].__setitem__('selected','SWEEP_TIMED'))
    add('dev instance changed', lambda r: r['dev_instances'][0]['arms']['W1']['TARGETED'].__setitem__('mean_wrong',5.0))
    add('chain hash changed', lambda r: r['chain'][0].__setitem__('hash','0'*64))
    add('summary changed', lambda r: r['summaries']['all']['W1']['SECRET_SWEEP'].__setitem__('caught_rate',0.9))
    add('replication verdict changed', lambda r: r.__setitem__('replication_verdict','NOT_SUPPORTED'))
    add('v1 verdict -> SUPPORTED', lambda r: r.__setitem__('verdict','BOUNDARY_CHECK_DOMINATES'), 'E372T_RUN_REPORT.v1.json')
    add('v1 H3 -> SUPPORTED', lambda r: r['hypotheses']['H3_secret_sweep_matches_sampling'].__setitem__('verdict','SUPPORTED'), 'E372T_RUN_REPORT.v1.json')
    add('D1 removed', lambda d: d.__setitem__('deviations',[]), 'E372T_DEVIATIONS.json')
    add('salt changed', lambda s: s.__setitem__('primary','00'*32), 'E372T_SALT_REVEALED.json')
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
        m=json.loads((d/'E372T_MANIFEST.json').read_text()); m['headline']['verdict']='NOT_SUPPORTED'; (d/'E372T_MANIFEST.json').write_text(json.dumps(m,indent=1))
        r=run(d); results.append({'mutation':'signed headline changed','target':'manifest','rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    out={'schema':'cain42.e372t.tamper.v1','count':len(results),'rejected':sum(1 for x in results if x['rejected']),'results':results}
    (A/'E372T_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1))
    print(json.dumps({'rejected':out['rejected'],'count':out['count']},indent=1))
    return 0 if out['rejected']==out['count'] else 1

if __name__=='__main__': sys.exit(main())
