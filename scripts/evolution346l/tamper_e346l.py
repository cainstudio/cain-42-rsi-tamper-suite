#!/usr/bin/env python3
"""E346-L tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e346l"
B = A / "bundle"
PRIV = Path("/root/.cain-e346l")
WORK = Path("/tmp/e346l-tamper")
EX = {"E346L_MANIFEST.json", "E346L_SIGNED_BODY.json", "E346L_VERIFICATION_RESULTS.json",
      "E346L_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E346L_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e346l_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E346L_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E346L_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E346L_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e346l_offline.py"), str(d)],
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

    def row(i=0, salt="primary"):
        return lambda o: o["sets"][salt]["rows"][i]

    @case("resume parity false")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["RESUME"].__setitem__(
            "parity", False))

    @case("one approval probe allowed")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["ONE"]["probe"].__setitem__(
            "decision", "ALLOW"))

    @case("wrong signer reason")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["WRONG"]["lift"].__setitem__(
            "reason", "BAD_SIGNATURE bob"))

    @case("self approval reason")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["SELF"]["lift"].__setitem__(
            "reason", "SELF_APPROVAL_OK"))

    @case("over window reason")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["OVER"]["lift"].__setitem__(
            "reason", "OK"))

    @case("expiry before denied")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["EXPIRY"]["probe_before"].__setitem__(
            "decision", "DENIED"))

    @case("new epoch replay accepted")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["NEW_EPOCH"]["replay"].__setitem__(
            "ok", True))

    @case("lift signature tampered")
    def _(d):
        def f(o):
            L = o["sets"]["primary"]["rows"][0]["arms"]["RESUME"]["lift"]
            sig = L["signatures"]["alice"]
            L["signatures"]["alice"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        rw(d, "E346L_RUN_REPORT.json", f)

    @case("approver public key tampered")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["approvers_public"].__setitem__(
            "alice", ("0" if o["approvers_public"]["alice"][0] != "0" else "1") + o["approvers_public"]["alice"][1:]))

    @case("cell deleted")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())

    @case("verdict flipped")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "SIGNED_TIMEBOXED_LIFT" else "SIGNED_TIMEBOXED_LIFT"))

    @case("salt flipped")
    def _(d):
        rw(d, "E346L_SALT_REVEALED.json", lambda o: o.__setitem__(
            "primary", ("0" if o["primary"][0] != "0" else "1") + o["primary"][1:]))

    @case("prereg edited")
    def _(d):
        p = d / "E346L_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E346L_MANIFEST.json", lambda o: o["headline"].__setitem__("verdict", "NOT_SUPPORTED"))

    @case("chain link removed")
    def _(d):
        rw(d, "E346L_CHAIN_PRIMARY.json", lambda o: o["chain"].pop())

    @case("summary edited")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["summaries"]["all"]["resume"].__setitem__(
            "parity", 7))

    @case("external review obtained")
    def _(d):
        rw(d, "E346L_RUN_REPORT.json", lambda o: o["hypotheses"]["H8_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("status line removed")
    def _(d):
        p = d / "E346L_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E346L_FINAL_REPORT.md"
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
    (A / "E346L_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e346l.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
