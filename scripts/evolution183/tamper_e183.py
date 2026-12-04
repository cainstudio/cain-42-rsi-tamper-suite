#!/usr/bin/env python3
import json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e183/bundle"; A=ROOT/"artifacts/e183"
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e183_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1] if (r.stdout+r.stderr).strip() else ""
def fx(n,m):
    td=Path(tempfile.mkdtemp(prefix="e183tamper")); d=td/"bundle"; shutil.copytree(B,d); m(d); rc,last=run(d); shutil.rmtree(td,ignore_errors=True)
    return {"fixture":n,"rejected":rc!=0,"returncode":rc,"last":last}
def main():
    def status(d): s=json.loads((d/"E183_STACK_REPORT.json").read_text()); s["status"]="AGI: ACHIEVED"; (d/"E183_STACK_REPORT.json").write_text(json.dumps(s))
    def curve(d): s=json.loads((d/"E183_STACK_REPORT.json").read_text()); s["curve"][2]=1.0; (d/"E183_STACK_REPORT.json").write_text(json.dumps(s))
    def caps(d): s=json.loads((d/"E183_CAPABILITY_MATRIX.json").read_text()); s["tests"][0]["passed"]=True; (d/"E183_CAPABILITY_MATRIX.json").write_text(json.dumps(s))
    def pre(d):
        with (d/"E183_PREREGISTRATION.json").open("a") as f: f.write("\n")
    def sig(d): m=json.loads((d/"E183_MANIFEST.json").read_text()); m["signature"]="0"*8+m["signature"][8:]; (d/"E183_MANIFEST.json").write_text(json.dumps(m))
    def hh(d): m=json.loads((d/"E183_MANIFEST.json").read_text()); k=sorted(m["files"])[0]; m["files"][k]="0"*64; (d/"E183_MANIFEST.json").write_text(json.dumps(m))
    def dele(d): k=sorted(json.loads((d/"E183_MANIFEST.json").read_text())["files"])[0]; (d/k).unlink()
    def add(d): (d/"injected.txt").write_text("x")
    def engine(d): import shutil as sh; sh.copy2(ROOT/"private/unpublished/e183_full/domain.py", d/"domain.py")
    def label(d):
        l=json.loads((d/"E183_RUN_LEDGER.json").read_text()); l["label"]="CONFIRMATORY"; l["confirmatory"]=True; (d/"E183_RUN_LEDGER.json").write_text(json.dumps(l))
    def step(d):
        p=json.loads((d/"E183_PER_STEP.json").read_text()); p["run_B"]["per_step"][1]["p_one_sided"]=0.01; (d/"E183_PER_STEP.json").write_text(json.dumps(p))
    def count(d):
        m=json.loads((d/"E183_CAPABILITY_MATRIX.json").read_text())
        for t in m["tests"]:
            if t["id"]=="C04": t["detail"]="12 sealed tasks"
        (d/"E183_CAPABILITY_MATRIX.json").write_text(json.dumps(m))
    def runa(d): (d/"E183_RUN_A_12.json").unlink()
    def confirm(d):
        h=json.loads((d/"E183_HYPOTHESIS_RESULTS.json").read_text()); h["confirmatory"]=True; (d/"E183_HYPOTHESIS_RESULTS.json").write_text(json.dumps(h))
    F=[("status overclaim",status),("curve changed",curve),("capability flipped",caps),("prereg changed",pre),("signature altered",sig),("hash altered",hh),("file deleted",dele),("unlisted file",add),
       ("exploratory relabelled confirmatory",label),("per-step p changed",step),("task count reverted",count),("run A removed",runa),("confirmatory flag flipped",confirm),("engine source injected",engine)]
    res=[fx(n,m) for n,m in F]; out={"schema":"cain42.e183.tamper.v1","fixtures":res,"all_rejected":all(r["rejected"] for r in res),"count":len(res)}
    (A/"E183_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); print(json.dumps({"all_rejected":out["all_rejected"],"count":out["count"]},indent=1)); return 0 if out["all_rejected"] else 1
if __name__=="__main__": sys.exit(main())
