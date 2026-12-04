#!/usr/bin/env python3
"""E231 adversarial verification: 14 fixtures; every invalid bundle must be rejected."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e231/bundle"
A = ROOT / "artifacts/e231"
PRIV = Path("/root/.cain-e231")
SKIP = {"E231_MANIFEST.json", "E231_SIGNED_BODY.json", "E231_VERIFICATION_RESULTS.json", "PUBLICATION.json", "E231_OMEGA_SEAL.json", "E231_TAMPER_RESULTS.json"}


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    if not leaves:
        return sha(b"")
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0]


def resign(d):
    from cryptography.hazmat.primitives import serialization
    man = json.loads((d / "E231_MANIFEST.json").read_text())
    files = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in SKIP and "__pycache__" not in p.parts)
    man["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in files}
    man["merkle_root"] = merkle(files)
    k = serialization.load_pem_private_key((PRIV / "e231_signing_key.pem").read_bytes(), password=None)
    body = {x: y for x, y in man.items() if x != "signature"}
    man["signature"] = k.sign(canon(body)).hex()
    (d / "E231_MANIFEST.json").write_text(json.dumps(man, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e231_offline.py"), str(d)], capture_output=True, text=True)
    lines = (r.stdout + r.stderr).strip().splitlines()
    fails = [l[5:] for l in lines if l.startswith("FAIL ")]
    return r.returncode, (fails[0] if fails else (lines[-1] if lines else ""))


def fx(name, mut, rs=False):
    td = Path(tempfile.mkdtemp(prefix="e231tamper"))
    d = td / "b"
    shutil.copytree(B, d)
    mut(d)
    if rs:
        resign(d)
    rc, why = run(d)
    shutil.rmtree(td, ignore_errors=True)
    return {"fixture": name, "rejected": rc != 0, "resigned": rs, "reason": why[:200]}


def load(d, n):
    return json.loads((d / n).read_text())


def save(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def main():
    def status(d):
        m = load(d, "E231_MANIFEST.json"); m["status"] = "AGI: ACHIEVED"; save(d, "E231_MANIFEST.json", m)
    def verdict(d):
        r = load(d, "E231_RUN_REPORT.json"); r["verdict"] = "NOT_SUPPORTED"; save(d, "E231_RUN_REPORT.json", r)
    def h2(d):
        r = load(d, "E231_RUN_REPORT.json"); r["hypotheses"]["H2"]["contrast"]["child_only"] = 24; save(d, "E231_RUN_REPORT.json", r)
    def addctx(d):
        r = load(d, "E231_RUN_REPORT.json"); r["context_final"].append([0, 29]); save(d, "E231_RUN_REPORT.json", r)
    def addscr(d):
        r = load(d, "E231_RUN_REPORT.json"); r["scratch"].append([1, 29]); save(d, "E231_RUN_REPORT.json", r)
    def task(d):
        t = load(d, "E231_SEALED_TASKS.json"); t["sealed"]["d0"] = t["sealed"]["d0"][:-1]; save(d, "E231_SEALED_TASKS.json", t)
    def devi(d):
        x = load(d, "E231_DEVIATIONS.json"); x["deviations"] = []; save(d, "E231_DEVIATIONS.json", x)
    def rex(d):
        x = load(d, "E231_PRIVATE_REEXECUTION.json"); x["agreement"] = False; save(d, "E231_PRIVATE_REEXECUTION.json", x)
    def manifest(d):
        t = load(d, "E231_SEALED_TASKS.json"); t["sealed"]["d1"][0]["level"] = 99; save(d, "E231_SEALED_TASKS.json", t)
    def sig(d):
        m = load(d, "E231_MANIFEST.json"); m["signature"] = "0" * 8 + m["signature"][8:]; save(d, "E231_MANIFEST.json", m)
    def hh(d):
        m = load(d, "E231_MANIFEST.json"); k = sorted(m["files"])[0]; m["files"][k] = "0" * 64; save(d, "E231_MANIFEST.json", m)
    def dele(d):
        (d / "E231_FINAL_REPORT.md").unlink()
    def unlisted(d):
        (d / "injected.txt").write_text("x")
    def engine(d):
        (d / "engine.py").write_text("# withheld source\n")
    F = [
        ("status overclaim", status, True), ("verdict changed", verdict, True), ("H2 count changed", h2, True),
        ("context set enlarged", addctx, True), ("scratch set enlarged", addscr, True), ("sealed task removed", task, True),
        ("deviation hidden", devi, True), ("same-code reproduction failed", rex, True), ("task content changed", manifest, True),
        ("engine source injected", engine, True), ("signature altered", sig, False), ("hash altered", hh, False),
        ("file deleted", dele, False), ("unlisted file", unlisted, False),
    ]
    res = [fx(n, m, rs) for n, m, rs in F]
    out = {"schema": "cain42.e231.tamper.v1", "generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
           "fixtures": res, "all_rejected": all(x["rejected"] for x in res), "count": len(res)}
    (A / "E231_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"all_rejected": out["all_rejected"], "count": out["count"], "failed": [x for x in res if not x["rejected"]]}, indent=1))
    return 0 if out["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
