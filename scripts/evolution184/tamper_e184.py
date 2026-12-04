#!/usr/bin/env python3
"""E184 tamper fixtures: simple corruption plus re-signed semantic tampering."""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]; B = ROOT / "artifacts/e184/bundle"; A = ROOT / "artifacts/e184"
sys.path.insert(0, str(ROOT))
from cain.cain2027.e184.evidence import key
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def sha(b): return __import__("hashlib").sha256(b).hexdigest()
def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves: return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i+1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]
def resign(d):
    man = json.loads((d / "E184_MANIFEST.json").read_text())
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in ("E184_MANIFEST.json", "E184_VERIFICATION_RESULTS.json", "PUBLICATION.json") and "__pycache__" not in p.parts and p.suffix != ".pyc")
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    k, _ = key(); body = {k2: v for k2, v in man.items() if k2 != "signature"}
    man["signature"] = k.sign(canon(body)).hex(); (d / "E184_MANIFEST.json").write_text(json.dumps(man, indent=1))
def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e184_offline.py"), str(d)], capture_output=True, text=True)
    lines = (r.stdout + r.stderr).strip().splitlines()
    return r.returncode, lines[-1] if lines else ""
def fixture(name, mutate, re_sign=False):
    td = Path(tempfile.mkdtemp(prefix="e184tamper")); d = td / "bundle"; shutil.copytree(B, d)
    mutate(d)
    if re_sign: resign(d)
    rc, last = run(d); shutil.rmtree(td, ignore_errors=True)
    return {"fixture": name, "rejected": rc != 0, "resigned": re_sign, "returncode": rc, "last": last}
def main():
    def status(d):
        m = json.loads((d / "E184_MANIFEST.json").read_text()); m["status"] = "AGI: ACHIEVED"; (d / "E184_MANIFEST.json").write_text(json.dumps(m))
    def curve(d):
        r = json.loads((d / "E184_RUN_REPORT.json").read_text()); r["replications"]["rep1"]["curve"][2] = 1.0; (d / "E184_RUN_REPORT.json").write_text(json.dumps(r))
    def pval(d):
        r = json.loads((d / "E184_RUN_REPORT.json").read_text()); r["pooled_per_step"][1]["p_one_sided"] = 0.5; (d / "E184_RUN_REPORT.json").write_text(json.dumps(r))
    def salt(d):
        s = json.loads((d / "E184_SALTS_REVEALED.json").read_text()); s["salts"]["rep1"] = "00" * 32; (d / "E184_SALTS_REVEALED.json").write_text(json.dumps(s))
    def uid(d):
        s = json.loads((d / "E184_SEALED_TASKS.json").read_text()); s["sealed"]["rep1"]["tasks"][0]["uid"] = "deadbeefdeadbeef"; (d / "E184_SEALED_TASKS.json").write_text(json.dumps(s))
    def caps(d):
        r = json.loads((d / "E184_RUN_REPORT.json").read_text()); r["replications"]["rep1"]["capabilities_passed"] = 12; (d / "E184_RUN_REPORT.json").write_text(json.dumps(r))
    def pre(d):
        with (d / "E184_PREREGISTRATION.json").open("a") as f: f.write("\n")
    def verdict(d):
        r = json.loads((d / "E184_RUN_REPORT.json").read_text()); r["verdict"] = "COMPOUNDING_NOT_ESTABLISHED"; (d / "E184_RUN_REPORT.json").write_text(json.dumps(r))
    def e183(d):
        l = json.loads((d / "E183_RUN_LEDGER.json").read_text()); l["label"] = "CONFIRMATORY"; l["confirmatory"] = True; (d / "E183_RUN_LEDGER.json").write_text(json.dumps(l))
    def sig(d):
        m = json.loads((d / "E184_MANIFEST.json").read_text()); m["signature"] = "0" * 8 + m["signature"][8:]; (d / "E184_MANIFEST.json").write_text(json.dumps(m))
    def hh(d):
        m = json.loads((d / "E184_MANIFEST.json").read_text()); k = sorted(m["files"])[0]; m["files"][k] = "0" * 64; (d / "E184_MANIFEST.json").write_text(json.dumps(m))
    def dele(d): (d / "E184_FINAL_REPORT.md").unlink()
    def add(d): (d / "injected.txt").write_text("x")
    def engine(d): shutil.copy2(ROOT/"private/unpublished/e184_full/engine_domain.py", d/"engine_domain.py")
    def h6(d):
        h = json.loads((d/"E184_HYPOTHESIS_RESULTS.json").read_text()); h["hypotheses"]["H6"]["verdict"] = "SUPPORTED"; (d/"E184_HYPOTHESIS_RESULTS.json").write_text(json.dumps(h))
    F = [("status overclaim (re-signed)", status, True), ("curve changed (re-signed)", curve, True),
         ("per-step p changed (re-signed)", pval, True), ("salt changed (re-signed)", salt, True),
         ("sealed uid changed (re-signed)", uid, True), ("capability count changed (re-signed)", caps, True),
         ("verdict changed (re-signed)", verdict, True), ("E183 relabelled confirmatory (re-signed)", e183, True),
         ("prereg changed", pre, False), ("signature altered", sig, False), ("hash altered", hh, False),
         ("file deleted", dele, False), ("unlisted file", add, False), ("engine source injected", engine, False),
         ("H6 partial flipped (re-signed)", h6, True)]
    res = [fixture(n, m, rs) for n, m, rs in F]
    out = {"schema": "cain42.e184.tamper.v1", "fixtures": res, "all_rejected": all(r["rejected"] for r in res), "count": len(res),
           "resigned_semantic_fixtures": sum(1 for r in res if r["resigned"])}
    (A / "E184_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"all_rejected": out["all_rejected"], "count": out["count"], "resigned": out["resigned_semantic_fixtures"]}, indent=1))
    return 0 if out["all_rejected"] else 1
if __name__ == "__main__": sys.exit(main())
