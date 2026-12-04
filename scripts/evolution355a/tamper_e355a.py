#!/usr/bin/env python3
"""E355-A tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e355a"
B = A / "bundle"
PRIV = Path("/root/.cain-e355a")
WORK = Path("/tmp/e355a-tamper")
EX = {"E355A_MANIFEST.json", "E355A_SIGNED_BODY.json", "E355A_VERIFICATION_RESULTS.json",
      "E355A_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E355A_OMEGA_SEAL.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e355a_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E355A_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E355A_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E355A_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e355a_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def main():
    out = []
    cases = []

    def case(name):
        def deco(fn):
            cases.append((name, fn))
            return fn
        return deco

    @case("A not co-signed")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["notarizations"]["A"]["response"].__setitem__(
            "verdict", "NOT_NOTARIZED"))

    @case("B not co-signed")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["notarizations"]["B"]["response"].__setitem__(
            "verdict", "NOT_NOTARIZED"))

    @case("offline A failed")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["notarizations"]["A"]["verify"].__setitem__(
            "verdict", "NOT_VERIFIED"))

    @case("tampered accepted")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["tampered_verify"].__setitem__(
            "verdict", "NOTARIZED"))

    @case("same sequence")
    def _(d):
        def f(o):
            o["results"]["notarizations"]["B"]["sequence"] = o["results"]["notarizations"]["A"]["sequence"]
        rw(d, "E355A_RUN_REPORT.json", f)

    @case("replay failed")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["notarizations"]["A_replay"]["verify"].__setitem__(
            "verdict", "NOT_VERIFIED"))

    @case("replay tampered accepted")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["results"]["replay_verify_tampered"].__setitem__(
            "verdict", "NOTARIZED"))

    @case("receipt digest tampered")
    def _(d):
        def f(o):
            r = o["results"]["notarizations"]["A"]["receipt"]
            dg = r["digest"]
            r["digest"] = ("0" if dg[0] != "0" else "1") + dg[1:]
        rw(d, "E355A_RUN_REPORT.json", f)

    @case("commit certificate tampered")
    def _(d):
        def f(o):
            qc = o["results"]["notarizations"]["A"]["receipt"]["commit_qc"]
            h = qc["decision_hash"]
            qc["decision_hash"] = ("0" if h[0] != "0" else "1") + h[1:]
        rw(d, "E355A_RUN_REPORT.json", f)

    @case("head A changed")
    def _(d):
        def f(o):
            h = o["results"]["heads"]["A"]
            o["results"]["heads"]["A"] = ("0" if h[0] != "0" else "1") + h[1:]
        rw(d, "E355A_RUN_REPORT.json", f)

    @case("verdict flipped")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "LIVE_LEDGER_ANCHORED" else "LIVE_LEDGER_ANCHORED"))

    @case("prereg edited")
    def _(d):
        p = d / "E355A_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E355A_MANIFEST.json", lambda o: o["headline"].__setitem__("verdict", "NOT_SUPPORTED"))

    @case("summary edited")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_live_anchor_accepted"].__setitem__(
            "verdict", "NOT_SUPPORTED"))

    @case("external review obtained")
    def _(d):
        rw(d, "E355A_RUN_REPORT.json", lambda o: o["hypotheses"]["H7_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("status line removed")
    def _(d):
        p = d / "E355A_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E355A_FINAL_REPORT.md"
        p.write_text(p.read_text() + "\nextra\n")

    for name, fn in cases:
        if WORK.exists():
            shutil.rmtree(WORK)
        shutil.copytree(B, WORK)
        fn(WORK)
        if name != "file changed after signing":
            resign(WORK)
        rc, tail = run(WORK)
        out.append({"case": name, "rejected": rc != 0, "tail": tail})
        print(name, "REJECTED" if rc != 0 else "ACCEPTED (BAD)", tail)
    ok = all(x["rejected"] for x in out)
    (A / "E355A_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e355a.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
