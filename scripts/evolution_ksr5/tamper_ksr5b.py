import json, shutil, subprocess, sys, tempfile
from pathlib import Path
src = Path(sys.argv[1]); ST = "KSR-5B (self-written witnesses)"
def jm(f, fn):
    def go(d):
        p = d / f; o = json.loads(p.read_text()); fn(o); p.write_text(json.dumps(o, indent=1))
    return go
def row(o): o[0]["SELF"] = 1 - o[0]["SELF"]
def cand(o): k = next(iter(o)); o[k]["self"] = o[k]["self"] + "\n# edit"
def cand_swap(o): k = next(iter(o)); o[k]["self"], o[k]["blind2"] = o[k]["blind2"], o[k]["self"]
def verdict(o): o["verdict"] = "SELF_WRITTEN_WITNESSES_SUPPORTED"
def rate(o): o["pass_rate"]["SELF"] = 0.9
def spend(o): o["spent_usd"] = 0.12
def hidden(o): k = next(iter(o)); o[k]["hidden_test"] = "pass"
def prereg(o): o["hard_cap_usd"] = 1.0
def expl(o): o["self_rescues_vs_g0_all"] = 3
C = {"row flip": jm("KSR5B_ROWS.json", row), "candidate edit": jm("CANDIDATES.json", cand), "candidate swap": jm("CANDIDATES.json", cand_swap),
     "verdict flip": jm("KSR5B_RESULT.json", verdict), "pass rate edit": jm("KSR5B_RESULT.json", rate), "ledger spend edit": jm("API_LEDGER.json", spend),
     "hidden test weakened": jm("TASKS.json", hidden), "prereg cap edit": jm("PREREGISTRATION.json", prereg), "exploratory edit": jm("EXPLORATORY_PARSED_SUBSET.json", expl)}
out = {}
for n, mut in C.items():
    t = Path(tempfile.mkdtemp()) / "b"; shutil.copytree(src, t); mut(t)
    subprocess.run([sys.executable, "scripts/evolution_ksr5/sign_ksr5.py", str(t), ST], capture_output=True)  # re-signed with the study key
    r = subprocess.run([sys.executable, "-I", str(t / "verify_ksr5b_offline.py"), str(t)], capture_output=True, text=True)
    out[n + " (re-signed)"] = "REJECTED" if r.returncode else "ACCEPTED"; print(out[n + " (re-signed)"], n)
rej = sum(v == "REJECTED" for v in out.values()); print(f"{rej}/{len(out)}")
Path("artifacts/ksr5_audit/b/KSR5B_TAMPER.json").write_text(json.dumps({"cases": out, "rejected": rej, "total": len(out)}, indent=1))
