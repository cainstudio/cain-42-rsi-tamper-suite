#!/usr/bin/env python3
"""E352-Q tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e352q"
B = A / "bundle"
PRIV = Path("/root/.cain-e352q")
WORK = Path("/tmp/e352q-tamper")
EX = {"E352Q_MANIFEST.json", "E352Q_SIGNED_BODY.json", "E352Q_VERIFICATION_RESULTS.json",
      "E352Q_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E352Q_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e352q_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E352Q_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E352Q_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E352Q_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e352q_offline.py"), str(d)],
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
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["PARITY"].__setitem__(
            "parity", False))

    @case("quota fourth accepted")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["QUOTA"]["results"][3]["lift"].__setitem__(
            "reason", "OK"))

    @case("quota repeated flag false")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["QUOTA"]["results"][2]["lift"].__setitem__(
            "repeated_cycle", False))

    @case("window third accepted")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["WINDOW"]["results"][2]["lift"].__setitem__(
            "reason", "OK"))

    @case("window fourth refused")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["WINDOW"]["results"][3]["lift"].__setitem__(
            "ok", False))

    @case("event chain tampered")
    def _(d):
        def f(o):
            e = o["events"][0]
            e["entry_hash"] = ("0" if e["entry_hash"][0] != "0" else "1") + e["entry_hash"][1:]
        rw(d, "E352Q_RUN_REPORT.json", f)

    @case("event row deleted")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["events"].pop())

    @case("lift chain tampered")
    def _(d):
        def f(o):
            l = o["lifts"][0]
            l["entry_hash"] = ("0" if l["entry_hash"][0] != "0" else "1") + l["entry_hash"][1:]
        rw(d, "E352Q_RUN_REPORT.json", f)

    @case("lift signature tampered")
    def _(d):
        def f(o):
            L = o["sets"]["primary"]["rows"][0]["arms"]["QUOTA"]["results"][0]["lift"]
            sig = L["signatures"]["alice"]
            L["signatures"]["alice"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        rw(d, "E352Q_RUN_REPORT.json", f)

    @case("approver key tampered")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["approvers_public"].__setitem__(
            "alice", ("0" if o["approvers_public"]["alice"][0] != "0" else "1") + o["approvers_public"]["alice"][1:]))

    @case("cell deleted")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())

    @case("verdict flipped")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "LIFT_QUOTA_ENFORCED" else "LIFT_QUOTA_ENFORCED"))

    @case("salt flipped")
    def _(d):
        rw(d, "E352Q_SALT_REVEALED.json", lambda o: o.__setitem__(
            "primary", ("0" if o["primary"][0] != "0" else "1") + o["primary"][1:]))

    @case("prereg edited")
    def _(d):
        p = d / "E352Q_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E352Q_MANIFEST.json", lambda o: o["headline"].__setitem__("verdict", "NOT_SUPPORTED"))

    @case("chain link removed")
    def _(d):
        rw(d, "E352Q_CHAIN_PRIMARY.json", lambda o: o["chain"].pop())

    @case("summary edited")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["summaries"]["all"]["quota"].__setitem__(
            "fourth_refused", 7))

    @case("external review obtained")
    def _(d):
        rw(d, "E352Q_RUN_REPORT.json", lambda o: o["hypotheses"]["H6_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("status line removed")
    def _(d):
        p = d / "E352Q_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E352Q_FINAL_REPORT.md"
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
    (A / "E352Q_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e352q.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
