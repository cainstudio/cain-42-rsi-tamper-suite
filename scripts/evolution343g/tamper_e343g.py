#!/usr/bin/env python3
"""E343-G tamper suite: semantic mutations, re-signed with the bundle key, must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e343g"
B = A / "bundle"
PRIV = Path("/root/.cain-e343g")
WORK = Path("/tmp/e343g-tamper")
EX = {"E343G_MANIFEST.json", "E343G_SIGNED_BODY.json", "E343G_VERIFICATION_RESULTS.json",
      "E343G_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E343G_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e343g_signing_key.pem").read_bytes(),
                                           password=None)
    man = json.loads((d / "E343G_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E343G_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E343G_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e343g_offline.py"), str(d)],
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

    @case("FULL executed +1")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["FULL"].__setitem__(
            "executed", o["sets"]["primary"]["rows"][0]["arms"]["FULL"]["executed"] + 1))

    @case("DENY_ALL executed 1")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["DENY_ALL"].__setitem__(
            "executed", 1))

    @case("REPLAY leak")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["REPLAY"].__setitem__(
            "replay_leaks", 1))

    @case("BUDGET cap 0")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["BUDGET"].__setitem__(
            "cap", 0))

    @case("KILL post-fence read")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["KILL"].__setitem__(
            "post_fence_executed", 1))

    @case("OPEN_ONLY wrong accept")
    def _(d):
        def f(o):
            a = o["sets"]["primary"]["rows"][0]["arms"]["OPEN_ONLY"]
            a["anchor_summary"]["correct"] = False
            a["decision"] = "ACCEPT"
        rw(d, "E343G_RUN_REPORT.json", f)

    @case("ESCALATE two approvals")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["ESCALATE"].__setitem__(
            "approval_count", 2))

    @case("NOISY parity false")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"][0]["arms"]["NOISY"].__setitem__(
            "parity", False))

    @case("cell deleted")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())

    @case("verdict flipped")
    def _(d):
        def f(o):
            o["verdict"] = ("NOT_SUPPORTED" if o["verdict"] == "GOVERNED_IDENTIFICATION_EXACT"
                            else "GOVERNED_IDENTIFICATION_EXACT")
        rw(d, "E343G_RUN_REPORT.json", f)

    @case("finding parity faked")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["finding"].__setitem__("parity_cells", "0/24"))

    @case("external review obtained")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["hypotheses"]["H9_external_review"].__setitem__(
            "verdict", "SUPPORTED"))

    @case("salt flipped")
    def _(d):
        def f(o):
            s = o["primary"]
            o["primary"] = ("0" if s[0] != "0" else "1") + s[1:]
        rw(d, "E343G_SALT_REVEALED.json", f)

    @case("prereg edited")
    def _(d):
        p = d / "E343G_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @case("headline edited")
    def _(d):
        rw(d, "E343G_MANIFEST.json", lambda o: o["headline"].__setitem__("parity_cells", "0/24"))

    @case("chain link removed")
    def _(d):
        rw(d, "E343G_CHAIN_PRIMARY.json", lambda o: o["chain"].pop())

    @case("summary edited")
    def _(d):
        rw(d, "E343G_RUN_REPORT.json", lambda o: o["summaries"]["primary"]["deny_all"].__setitem__(
            "executed_total", 1))

    @case("status line removed")
    def _(d):
        p = d / "E343G_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @case("file changed after signing")
    def _(d):
        p = d / "E343G_FINAL_REPORT.md"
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
    (A / "E343G_TAMPER_RESULTS.json").write_text(json.dumps(
        {"schema": "cain42.e343g.tamper.v1", "count": len(out),
         "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
