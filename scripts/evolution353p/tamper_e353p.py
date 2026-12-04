#!/usr/bin/env python3
"""E353-P tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e353p"
B = A / "bundle"
PRIV = Path("/root/.cain-e353p")
WORK = Path("/tmp/e353p-tamper")
EX = {"E353P_MANIFEST.json", "E353P_SIGNED_BODY.json", "E353P_VERIFICATION_RESULTS.json",
      "E353P_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E353P_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e353p_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E353P_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E353P_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E353P_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e353p_offline.py"), str(d)],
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

    @case("parity false")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["PARITY"].__setitem__(
            "parity", False))

    @case("OK fourth accepted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["OK"]["results"][3].__setitem__(
            "reason", "OK"))

    @case("OK policy hash empty")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["OK"]["results"][0].__setitem__(
            "policy_hash", ""))

    @case("tampered accepted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["TAMPERED"]["results"][0].__setitem__(
            "reason", "OK"))

    @case("one approver accepted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["ONE"]["results"][0].__setitem__(
            "reason", "OK"))

    @case("expired accepted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["EXPIRED"]["results"][0].__setitem__(
            "reason", "OK"))

    @case("missing accepted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["MISSING"]["results"][0].__setitem__(
            "reason", "OK"))

    @case("no policy refused")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["NO_POLICY"]["results"][0].__setitem__(
            "ok", False))

    @case("policy signature tampered")
    def _(d):
        def f(o):
            sig = o["policies"]["ok"]["signatures"]["alice"]
            o["policies"]["ok"]["signatures"]["alice"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        rw(d, "E353P_RUN_REPORT.json", f)

    @case("policy statement edited")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["policies"]["ok"]["statement"].__setitem__(
            "lifetime_cap", 9))

    @case("cell deleted")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())

    @case("verdict flipped")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "SIGNED_RECOVERY_POLICY" else "SIGNED_RECOVERY_POLICY"))

    @case("salt flipped")
    def _(d):
        rw(d, "E353P_SALT_REVEALED.json", lambda o: o.__setitem__(
            "primary", ("0" if o["primary"][0] != "0" else "1") + o["primary"][1:]))

    @case("prereg edited")
    def _(d):
        p = d / "E353P_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E353P_MANIFEST.json", lambda o: o["headline"].__setitem__("verdict", "NOT_SUPPORTED"))

    @case("chain link removed")
    def _(d):
        rw(d, "E353P_CHAIN_PRIMARY.json", lambda o: o["chain"].pop())

    @case("summary edited")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["summaries"]["all"]["ok"].__setitem__(
            "fourth_refused", 7))

    @case("external review obtained")
    def _(d):
        rw(d, "E353P_RUN_REPORT.json", lambda o: o["hypotheses"]["H8_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("status line removed")
    def _(d):
        p = d / "E353P_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E353P_FINAL_REPORT.md"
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
    (A / "E353P_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e353p.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
