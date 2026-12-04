#!/usr/bin/env python3
"""E362-B tamper suite: mutate the bundle (re-signing the manifest) and require rejection."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e362b"
B = A / "bundle"
PRIV = Path("/root/.cain-e362b")
W = Path("/tmp/e362b-tamper")
EX = {"E362B_MANIFEST.json", "E362B_SIGNED_BODY.json", "E362B_VERIFICATION_RESULTS.json",
      "E362B_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E362B_OMEGA_SEAL.json"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    l = sorted(sha(p.read_bytes()) for p in paths)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e362b_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E362B_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E362B_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E362B_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e362b_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def main():
    cases = []

    def c(n):
        def deco(fn):
            cases.append((n, fn))
            return fn
        return deco

    @c("proof sibling altered")
    def _(d):
        def f(o):
            o["batches"][0]["proofs"][0]["path"][0][1] = "0" * 64
        rw(d, "E362B_RUN_REPORT.json", f)

    @c("batch root changed")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o["batches"][0].__setitem__("root", "1" * 64))

    @c("batch entry removed")
    def _(d):
        def f(o):
            o["batches"][0]["entries"].pop()
        rw(d, "E362B_RUN_REPORT.json", f)

    @c("entry hash replaced")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o["batches"][1]["entries"].__setitem__(0, "2" * 64))

    @c("tamper flag cleared")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o.__setitem__("tamper_ok", False))

    @c("anchor down marked up")
    def _(d):
        def f(o):
            o["down"]["http"] = 200
            o["down"]["error"] = None
        rw(d, "E362B_RUN_REPORT.json", f)

    @c("receipt digest changed")
    def _(d):
        def f(o):
            o["batches"][0]["receipt"]["digest"] = "3" * 64
        rw(d, "E362B_RUN_REPORT.json", f)

    @c("verdict flipped")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "BATCHED_ANCHOR_PROOFS" else "BATCHED_ANCHOR_PROOFS"))

    @c("anchor count inflated")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_batched_anchors"].__setitem__("anchors", 3))

    @c("external obtained")
    def _(d):
        rw(d, "E362B_RUN_REPORT.json", lambda o: o["hypotheses"]["H6_external_review"].__setitem__("verdict", "SUPPORTED"))

    @c("prereg edited")
    def _(d):
        p = d / "E362B_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @c("headline sequences changed")
    def _(d):
        def f(o):
            o["headline"]["sequences"] = [1, 2]
        rw(d, "E362B_MANIFEST.json", f)

    @c("ledger row removed")
    def _(d):
        rw(d, "E362B_LEDGER.json", lambda o: o.pop())

    @c("status removed")
    def _(d):
        p = d / "E362B_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @c("file changed")
    def _(d):
        p = d / "E362B_FINAL_REPORT.md"
        p.write_text(p.read_text() + "\nextra\n")

    out = []
    for n, fn in cases:
        if W.exists():
            shutil.rmtree(W)
        shutil.copytree(B, W)
        fn(W)
        if n != "file changed":
            resign(W)
        rc, tail = run(W)
        out.append({"case": n, "rejected": rc != 0, "tail": tail})
        print(n, "REJECTED" if rc != 0 else "ACCEPTED (BAD)", tail)
    ok = all(x["rejected"] for x in out)
    (A / "E362B_TAMPER_RESULTS.json").write_text(json.dumps(
        {"count": len(out), "rejected": sum(1 for x in out if x["rejected"]),
         "all_rejected": ok, "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
