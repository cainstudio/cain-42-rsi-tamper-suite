#!/usr/bin/env python3
"""E345-R tamper suite: semantic mutations re-signed with the bundle key must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e345r"
B = A / "bundle"
PRIV = Path("/root/.cain-e345r")
WORK = Path("/tmp/e345r-tamper")
EX = {"E345R_MANIFEST.json", "E345R_SIGNED_BODY.json", "E345R_VERIFICATION_RESULTS.json",
      "E345R_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E345R_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e345r_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E345R_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E345R_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E345R_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e345r_offline.py"), str(d)],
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

    @case("post-fence read")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["EPOCH"].__setitem__(
            "post_fence_executed", 1))

    @case("epoch not revoked")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["EPOCH"].__setitem__(
            "revoked", False))

    @case("executed not at fence")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["EPOCH"].__setitem__(
            "executed", 1))

    @case("parity false")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["PARITY"].__setitem__(
            "parity", False))

    @case("mint executed 1")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["MINT_DENIED"].__setitem__(
            "executed", 1))

    @case("token accepted")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["TOKEN_DEAD"].__setitem__(
            "ok", True))

    @case("revocation row deleted")
    def _(d):
        rw(d, "E345R_REVOCATIONS.json", lambda o: (o["rows"].pop(), o.__setitem__("count", len(o["rows"]))))

    @case("revocation count edited")
    def _(d):
        rw(d, "E345R_REVOCATIONS.json", lambda o: o.__setitem__("count", 15))

    @case("cell deleted")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())

    @case("verdict flipped")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "IMMEDIATE_CROSS_PROCESS_REVOCATION"
            else "IMMEDIATE_CROSS_PROCESS_REVOCATION"))

    @case("salt flipped")
    def _(d):
        rw(d, "E345R_SALT_REVEALED.json", lambda o: o.__setitem__(
            "primary", ("0" if o["primary"][0] != "0" else "1") + o["primary"][1:]))

    @case("prereg edited")
    def _(d):
        p = d / "E345R_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E345R_MANIFEST.json", lambda o: o["headline"].__setitem__("verdict", "NOT_SUPPORTED"))

    @case("chain link removed")
    def _(d):
        rw(d, "E345R_CHAIN_PRIMARY.json", lambda o: o["chain"].pop())

    @case("summary edited")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["summaries"]["all"]["epoch"].__setitem__(
            "post_fence_total", 1))

    @case("external review obtained")
    def _(d):
        rw(d, "E345R_RUN_REPORT.json", lambda o: o["hypotheses"]["H5_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("status line removed")
    def _(d):
        p = d / "E345R_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E345R_FINAL_REPORT.md"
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
    (A / "E345R_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e345r.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
