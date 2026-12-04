import json, shutil, subprocess, sys, tempfile
from pathlib import Path
B = Path(__file__).resolve().parents[2]/"artifacts/level_e10c/bundle"
def run(d):
    p = subprocess.run([sys.executable,"-I",str(d/"verify_leve10c_offline.py"),str(d)],capture_output=True,text=True)
    return p.returncode==0
def main():
    assert run(B)
    cases=[]
    def case(name, fn):
        d=Path(tempfile.mkdtemp())
        for p in B.iterdir():
            if p.is_file(): shutil.copy2(p,d/p.name)
        fn(d); cases.append((name, not run(d))); shutil.rmtree(d)
    def ej(fn,f):
        def m(d):
            x=json.loads((d/fn).read_text()); f(x); (d/fn).write_text(json.dumps(x,indent=1))
        return m
    case("verdict",ej("LEVEL_E10C_FINAL_REPORT.json",lambda x:x.update(verdict="UNPAIRED_PROTOCOL_EFFECT")))
    case("hyp",ej("LEVEL_E10C_FINAL_REPORT.json",lambda x:x["hypotheses"]["H2_REC_I3_gt_MATCHED"].update(mean=0.9)))
    case("row",ej("LEVEL_E10C_SEALED_ROWS.json",lambda x:x[0].update(util=min(1.0,x[0]["util"]+0.2))))
    case("truth",ej("LEVEL_E10C_SEALED_ROWS.json",lambda x:x[0].update(truth=[0,1,2] if x[0]["truth"]!=[0,1,2] else [3,4,5])))
    case("delete",lambda d:(d/"SALTS.commitment.json").unlink())
    case("merkle",lambda d:(d/"MERKLE_ROOT.txt").write_text("0"*64+"\n"))
    print(f"tamper: {sum(1 for _,r in cases if r)}/{len(cases)} rejected")
    for n,r in cases: print(("REJECTED " if r else "ACCEPTED!! ")+n)
    assert all(r for _,r in cases)
if __name__=="__main__": main()
