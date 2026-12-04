#!/usr/bin/env python3
import json,shutil,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]; B=ROOT/"artifacts/e175/bundle"; A=ROOT/"artifacts/e175"
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_e175_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1] if (r.stdout+r.stderr).strip() else ""
def fx(n,m):
    td=Path(tempfile.mkdtemp(prefix="e175tamper")); d=td/"bundle"; shutil.copytree(B,d); m(d); rc,last=run(d); shutil.rmtree(td,ignore_errors=True)
    return {"fixture":n,"rejected":rc!=0,"returncode":rc,"last":last}
def main():
    def status(d): s=json.loads((d/"E175_EXPERIMENT_SUMMARY.json").read_text()); s["status"]="AGI: ACHIEVED"; (d/"E175_EXPERIMENT_SUMMARY.json").write_text(json.dumps(s))
    def score(d): s=json.loads((d/"E175_SOFTWARE_REPORT.json").read_text()); s["problems"][0]["solved"]=False; (d/"E175_SOFTWARE_REPORT.json").write_text(json.dumps(s))
    def pre(d):
        with (d/"E175_PREREGISTRATION.json").open("a") as f: f.write("\n")
    def sig(d): m=json.loads((d/"E175_MANIFEST.json").read_text()); m["signature"]="0"*8+m["signature"][8:]; (d/"E175_MANIFEST.json").write_text(json.dumps(m))
    def hh(d): m=json.loads((d/"E175_MANIFEST.json").read_text()); k=sorted(m["files"])[0]; m["files"][k]="0"*64; (d/"E175_MANIFEST.json").write_text(json.dumps(m))
    def dele(d): k=sorted(json.loads((d/"E175_MANIFEST.json").read_text())["files"])[0]; (d/k).unlink()
    def add(d): (d/"injected.txt").write_text("x")
    def math(d): k=json.loads((d/"E175_ANSWER_KEY.json").read_text()); k["math"]["M06"]="1"; (d/"E175_ANSWER_KEY.json").write_text(json.dumps(k))
    F=[("status overclaim",status),("software score changed",score),("prereg changed",pre),("signature altered",sig),("hash altered",hh),("file deleted",dele),("unlisted file",add),("math answer changed",math)]
    res=[fx(n,m) for n,m in F]; out={"schema":"cain42.e175.tamper.v1","fixtures":res,"all_rejected":all(r["rejected"] for r in res),"count":len(res)}
    (A/"E175_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); print(json.dumps({"all_rejected":out["all_rejected"],"count":out["count"]},indent=1)); return 0 if out["all_rejected"] else 1
if __name__=="__main__": sys.exit(main())
