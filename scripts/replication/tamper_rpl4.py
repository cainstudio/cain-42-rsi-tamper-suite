#!/usr/bin/env python3
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
B=Path("artifacts/rpl4/bundle").resolve(); A=Path("artifacts/rpl4").resolve()
def run(d):
    r=subprocess.run([sys.executable,"-I",str(d/"verify_rpl4_offline.py"),str(d)],capture_output=True,text=True)
    return r.returncode,(r.stdout+r.stderr).strip().splitlines()[-1][:140]
def mut(fn):
    t=Path(tempfile.mkdtemp(prefix="rpl4-t-")); d=t/"b"; shutil.copytree(B,d); fn(d); return d
cases=[]
def v(d):
    p=d/"RPL4_RUN_REPORT.json"; o=json.loads(p.read_text()); o["verdict"]="REPLICATION_FAILED"; p.write_text(json.dumps(o,indent=1))
def c(d):
    p=d/"RPL4_RUN_REPORT.json"; o=json.loads(p.read_text()); o["cases"][0]["pass"]=False; p.write_text(json.dumps(o,indent=1))
def m(d):
    p=d/"RPL4_MANIFEST.json"; o=json.loads(p.read_text()); o["headline"]["passed"]=0; p.write_text(json.dumps(o,indent=1))
for n,fn in [("verdict",v),("case",c),("manifest",m)]:
    d=mut(fn); rc,last=run(d); cases.append({"case":n,"rejected":rc!=0,"last":last}); shutil.rmtree(d.parent,ignore_errors=True)
out={"schema":"cain42.rpl4.tamper.v1","count":len(cases),"rejected":sum(1 for x in cases if x["rejected"]),"cases":cases}
(A/"RPL4_TAMPER_RESULTS.json").write_text(json.dumps(out,indent=1)); print(json.dumps(out,indent=1))
if out["rejected"]!=out["count"]: raise SystemExit(1)
