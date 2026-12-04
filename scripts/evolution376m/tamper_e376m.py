#!/usr/bin/env python3
"""Mutate the E376M bundle and confirm the standalone verifier rejects every mutation."""
from __future__ import annotations
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e376m"; B = A / "bundle"; VER = "verify_e376m_offline.py"
EX = {"E376M_MANIFEST.json", "E376M_SIGNED_BODY.json", "E376M_TAMPER_RESULTS.json", "E376M_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E376M_OMEGA_SEAL.json"}

def sha(b):
    import hashlib; return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((Path('/root/.cain-e376m')/'e376m_signing_key.pem').read_bytes(), password=None)
    m = json.loads((d/'E376M_MANIFEST.json').read_text()); m.pop('signature', None)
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
    (d/'E376M_MANIFEST.json').write_text(json.dumps(m, indent=1))

def run(d): return subprocess.run([sys.executable,'-I',str(d/VER),str(d)],capture_output=True,text=True)

def main():
    muts=[]
    def add(n,f,t='E376M_RUN_REPORT.json'): muts.append((n,f,t))
    add('verdict -> NOT_SUPPORTED', lambda r: r.__setitem__('verdict','NOT_SUPPORTED'))
    add('uniform latency changed', lambda r: r['instances'][0]['cells']['64']['adversaries']['UNRESTRICTED']['PERSISTENT']['UNIFORM'].__setitem__('latency',1))
    add('skew latency changed', lambda r: r['instances'][1]['cells']['128']['adversaries']['UNRESTRICTED']['PERSISTENT']['SKEW'].__setitem__('latency',1))
    add('random latency changed', lambda r: r['instances'][2]['cells']['64']['adversaries']['UNRESTRICTED']['PERSISTENT']['RANDOM'].__setitem__('latency',1))
    add('uniform cost changed', lambda r: r['instances'][3]['cells']['64']['adversaries']['UNRESTRICTED']['W1']['UNIFORM'].__setitem__('cost',1.0))
    add('full cost changed', lambda r: r['instances'][4]['cells']['64']['adversaries']['UNRESTRICTED']['W1']['FULL'].__setitem__('cost',1.0))
    add('caught changed', lambda r: r['instances'][5]['cells']['64']['adversaries']['UNRESTRICTED']['W1']['RANDOM'].__setitem__('caught_rate',1.0))
    add('uniform gap changed', lambda r: r['instances'][6]['cells']['64'].__setitem__('uniform_gap',3))
    add('random meta changed', lambda r: r['instances'][7]['cells']['64'].__setitem__('random_worst_mean',1.0))
    add('H1 verdict changed', lambda r: r['hypotheses']['H1_uniform_bound'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H2 verdict changed', lambda r: r['hypotheses']['H2_skew_is_exploitable'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H3 verdict changed', lambda r: r['hypotheses']['H3_skew_wins_when_restricted'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H6 verdict changed', lambda r: r['hypotheses']['H6_replication'].__setitem__('verdict','NOT_SUPPORTED'))
    add('H8 verdict changed', lambda r: r['hypotheses']['H8_dev_selection'].__setitem__('verdict','NOT_SUPPORTED'))
    add('selection changed', lambda r: r['selection'].__setitem__('selected','SKEW'))
    add('dev cell changed', lambda r: r['dev_instances'][0]['cells']['64']['adversaries']['UNRESTRICTED']['PERSISTENT']['UNIFORM'].__setitem__('latency',99))
    add('chain hash changed', lambda r: r['chain'][0].__setitem__('hash','0'*64))
    add('summary changed', lambda r: r['summaries']['all']['64']['UNRESTRICTED']['PERSISTENT']['UNIFORM'].__setitem__('latency',9))
    add('replication verdict changed', lambda r: r.__setitem__('replication_verdict','NOT_SUPPORTED'))
    add('deviation added', lambda d: d.__setitem__('deviations',[{'id':'DX'}]), 'E376M_DEVIATIONS.json')
    add('salt changed', lambda s: s.__setitem__('primary','00'*32), 'E376M_SALT_REVEALED.json')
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
        m=json.loads((d/'E376M_MANIFEST.json').read_text()); m['headline']['verdict']='NOT_SUPPORTED'; (d/'E376M_MANIFEST.json').write_text(json.dumps(m,indent=1))
        r=run(d); results.append({'mutation':'signed headline changed','target':'manifest','rejected':r.returncode!=0,'output':(r.stdout+r.stderr).strip()[-200:]})
    out={'schema':'cain42.e376m.tamper.v1','count':len(results),'rejected':sum(1 for x in results if x['rejected']),'results':results}
    (A/'E376M_TAMPER_RESULTS.json').write_text(json.dumps(out,indent=1))
    print(json.dumps({'rejected':out['rejected'],'count':out['count']},indent=1))
    return 0 if out['rejected']==out['count'] else 1

if __name__=='__main__': sys.exit(main())
