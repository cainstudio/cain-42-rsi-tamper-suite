#!/usr/bin/env python3
"""E368-B tamper suite: mutate the bundle (re-signing the manifest) and require rejection."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e368b"
B = A / "bundle"
PRIV = Path("/root/.cain-e368b")
W = Path("/tmp/e368b-tamper")
EX = {"E368B_MANIFEST.json", "E368B_SIGNED_BODY.json", "E368B_VERIFICATION_RESULTS.json",
      "E368B_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E368B_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((PRIV / "e368b_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E368B_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file()
                   and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
                   and not x.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E368B_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E368B_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def arm(o, name):
    return next(a for a in o["arms"] if a["name"] == name)


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e368b_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def main():
    cases = []

    def c(n):
        def deco(fn):
            cases.append((n, fn))
            return fn
        return deco

    @c("batch4 accepted lowered")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json", lambda o: arm(o, "batch4").__setitem__("accepted", 7))

    @c("batch4 anchors inflated")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json", lambda o: arm(o, "batch4").__setitem__("anchors", 3))

    @c("inclusion proof altered")
    def _(d):
        def f(o):
            row = arm(o, "batch4")["rows"][0]
            pf = json.loads(row["batch_proof"])
            pf[0][1] = "0" * 64
            row["batch_proof"] = json.dumps(pf)
        rw(d, "E368B_RUN_REPORT.json", f)

    @c("batch root changed")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json",
           lambda o: arm(o, "batch4")["rows"][0].__setitem__("batch_root", "1" * 64))

    @c("ledger entry hash changed")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json",
           lambda o: arm(o, "early")["rows"][0].__setitem__("entry_hash", "2" * 64))

    @c("down refusals reduced")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json", lambda o: arm(o, "down")["refused"].pop())

    @c("down row fabricated")
    def _(d):
        def f(o):
            a = arm(o, "batch4")
            arm(o, "down")["rows"].append(json.loads(json.dumps(a["rows"][0])))
        rw(d, "E368B_RUN_REPORT.json", f)

    @c("early anchors inflated")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json", lambda o: arm(o, "early").__setitem__("anchors", 2))

    @c("optout sequence removed")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json",
           lambda o: arm(o, "optout")["rows"][0].__setitem__("anchor_sequence", None))

    @c("receipt digest changed")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json",
           lambda o: arm(o, "batch4")["receipts"][0]["receipt"].__setitem__("digest", "3" * 64))

    @c("accept time before anchor")
    def _(d):
        def f(o):
            r = arm(o, "batch4")["results"][0]
            r["accepted_at"] = (r.get("anchor_finished_at") or 1.0) - 1.0
        rw(d, "E368B_RUN_REPORT.json", f)

    @c("verdict flipped")
    def _(d):
        rw(d, "E368B_RUN_REPORT.json", lambda o: o.__setitem__(
            "verdict", "NOT_SUPPORTED" if o["verdict"] == "SYNCHRONOUS_BATCH_ANCHOR_SUPPORTED"
            else "SYNCHRONOUS_BATCH_ANCHOR_SUPPORTED"))

    @c("prereg edited")
    def _(d):
        p = d / "E368B_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @c("deviation removed")
    def _(d):
        rw(d, "E368B_DEVIATIONS.json", lambda o: o["deviations"].pop(1))

    @c("status removed")
    def _(d):
        p = d / "E368B_PUBLIC_SUMMARY.md"
        p.write_text(p.read_text().replace("AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL", ""))

    @c("file changed")
    def _(d):
        p = d / "E368B_FINAL_REPORT.md"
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
    (A / "E368B_TAMPER_RESULTS.json").write_text(json.dumps(
        {"count": len(out), "rejected": sum(1 for x in out if x["rejected"]),
         "all_rejected": ok, "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
