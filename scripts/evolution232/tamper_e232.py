#!/usr/bin/env python3
"""E232 adversarial verification: every invalid bundle must be rejected."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e232/bundle"
A = ROOT / "artifacts/e232"
PRIV = Path("/root/.cain-e232")
SKIP = {"E232_MANIFEST.json", "E232_SIGNED_BODY.json", "E232_VERIFICATION_RESULTS.json", "PUBLICATION.json", "E232_OMEGA_SEAL.json", "E232_TAMPER_RESULTS.json"}


def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()
def sha(b): return hashlib.sha256(b).hexdigest()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves: return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]


def resign(d):
    from cryptography.hazmat.primitives import serialization
    man = json.loads((d / "E232_MANIFEST.json").read_text())
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in SKIP and "__pycache__" not in p.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    k = serialization.load_pem_private_key((PRIV / "e232_signing_key.pem").read_bytes(), password=None)
    body = {x: y for x, y in man.items() if x != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "E232_MANIFEST.json").write_text(json.dumps(man, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e232_offline.py"), str(d)], capture_output=True, text=True)
    lines = (r.stdout + r.stderr).strip().splitlines()
    fails = [l[5:] for l in lines if l.startswith("FAIL ")]
    return r.returncode, (fails[0] if fails else (lines[-1] if lines else ""))


def fx(name, mut, rs=False):
    td = Path(tempfile.mkdtemp(prefix="e232tamper")); d = td / "b"; shutil.copytree(B, d); mut(d)
    if rs: resign(d)
    rc, why = run(d); shutil.rmtree(td, ignore_errors=True)
    return {"fixture": name, "rejected": rc != 0, "resigned": rs, "reason": why[:200]}


def load(d, n): return json.loads((d / n).read_text())
def save(d, n, o): (d / n).write_text(json.dumps(o, indent=1))


def main():
    def status(d):
        m = load(d, "E232_MANIFEST.json"); m["status"] = "AGI: ACHIEVED"; save(d, "E232_MANIFEST.json", m)
    def verdict(d):
        r = load(d, "E232_RUN_REPORT.json"); r["verdict"] = "NOT_SUPPORTED"; save(d, "E232_RUN_REPORT.json", r)
    def h1(d):
        r = load(d, "E232_RUN_REPORT.json"); r["experiments"]["A_main"]["H1"]["child_only"] = 999; save(d, "E232_RUN_REPORT.json", r)
    def add(d):
        r = load(d, "E232_RESULTS.json"); r["experiments"]["A_main"]["content"].append(39); save(d, "E232_RESULTS.json", r)
    def prog(d):
        t = load(d, "E232_TASKS.json"); t["tasks"]["main"]["target"][0]["program"] = [0]; save(d, "E232_TASKS.json", t)
    def task(d):
        t = load(d, "E232_TASKS.json"); t["tasks"]["main"]["target"] = t["tasks"]["main"]["target"][:-1]; save(d, "E232_TASKS.json", t)
    def devi(d):
        x = load(d, "E232_DEVIATIONS.json"); x["deviations"] = []; save(d, "E232_DEVIATIONS.json", x)
    def mech(d):
        r = load(d, "E232_RUN_REPORT.json"); r["hypotheses"]["H11_learning_mechanism"]["delta"] = 1; save(d, "E232_RUN_REPORT.json", r)
    def chain(d):
        r = load(d, "E232_RUN_REPORT.json"); r["hypotheses"]["H12_recursive_chain"]["promotions"] = 5; save(d, "E232_RUN_REPORT.json", r)
    def drift(d):
        r = load(d, "E232_RUN_REPORT.json"); r["experiments"]["D_drift"]["arms"]["full"]["solved"] = [1, 2, 3]; save(d, "E232_RUN_REPORT.json", r)
    def boundary(d):
        p = d / "E232_PUBLIC_SUMMARY.md"; p.write_text(p.read_text().replace("not open-world", "open-world"))
    def sig(d):
        m = load(d, "E232_MANIFEST.json"); m["signature"] = "0" * 8 + m["signature"][8:]; save(d, "E232_MANIFEST.json", m)
    def hh(d):
        m = load(d, "E232_MANIFEST.json"); k = sorted(m["files"])[0]; m["files"][k] = "0" * 64; save(d, "E232_MANIFEST.json", m)
    def dele(d): (d / "E232_FINAL_REPORT.md").unlink()
    def unlisted(d): (d / "injected.txt").write_text("x")
    def engine(d): (d / "engine.py").write_text("# withheld source\n")
    F = [("status overclaim", status, True), ("verdict changed", verdict, True), ("H1 count changed", h1, True),
         ("content set enlarged", add, True), ("hidden program changed", prog, True), ("task removed", task, True),
         ("deviation hidden", devi, True), ("mechanism delta changed", mech, True), ("chain promotions changed", chain, True),
         ("drift counts changed", drift, True), ("public boundary removed", boundary, True), ("engine source injected", engine, True),
         ("signature altered", sig, False), ("hash altered", hh, False), ("file deleted", dele, False), ("unlisted file", unlisted, False)]
    res = [fx(n, m, rs) for n, m, rs in F]
    out = {"schema": "cain42.e232.tamper.v1", "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "fixtures": res, "all_rejected": all(x["rejected"] for x in res), "count": len(res)}
    (A / "E232_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"all_rejected": out["all_rejected"], "count": out["count"], "failed": [x for x in res if not x["rejected"]]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
