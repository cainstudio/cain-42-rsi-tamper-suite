#!/usr/bin/env python3
"""FMR tamper suite. Usage: tamper_fmr.py --case N   (one mutation)  |  tamper_fmr.py  (all, serial)."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/fmr"
B = A / "bundle"
P = Path("/root/.cain-fmr")
EX = {"FMR_MANIFEST.json", "FMR_SIGNED_BODY.json", "FMR_VERIFICATION_RESULTS.json",
      "FMR_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "FMR_OMEGA_SEAL.json", "FMR_PUBKEY.pem"}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(ps):
    l = sorted(sha(p.read_bytes()) for p in ps)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((P / "fmr_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "FMR_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts and not x.name.endswith(("-wal", "-shm")))
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "FMR_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "FMR_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_fmr_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def build_cases():
    cases = []

    def c(n):
        def de(fn):
            cases.append((n, fn))
            return fn
        return de

    @c("memory entry value altered")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["raw"]["entries"][0].__setitem__("value", {"tampered": 1}))

    @c("memory entry deleted")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["raw"]["entries"].pop(0))

    @c("solo consistent set altered")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["arms"]["salt1"]["SOLO_SHARD"].__setitem__("consistent_set", 1))

    @c("federated exact flipped")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["arms"]["salt1"]["FEDERATED"].__setitem__("exact", False))

    @c("poison choice altered")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["arms"]["salt1"]["FEDERATED_POISON"].__setitem__("choice", 0))

    @c("verdict flipped")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "FEDERATED_PRIVACY_BOUNDARY_SUPPORTED"))

    @c("H4 verdict flipped")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H4_audit_restores"].__setitem__("verdict", "NOT_SUPPORTED"))

    @c("salt altered")
    def _(d):
        rw(d, "SALTS.json", lambda o: o.__setitem__("salt1", "00" * 32))

    @c("prereg altered")
    def _(d):
        rw(d, "FMR_PREREGISTRATION.json", lambda o: o.__setitem__("title", "tampered"))

    @c("unlisted file added")
    def _(d):
        (d / "EXTRA.txt").write_text("x")

    @c("re-signed verdict flip")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "FEDERATED_PRIVACY_BOUNDARY_SUPPORTED"))
        resign(d)

    @c("re-signed federated set size")
    def _(d):
        rw(d, "FMR_RUN_REPORT.json", lambda o: o["arms"]["salt1"]["FEDERATED"].__setitem__("consistent_set", 2))
        resign(d)
    return cases


def one(i):
    name, fn = build_cases()[i]
    d = Path(f"/tmp/fmr-tamper-{i}")
    if d.exists():
        shutil.rmtree(d)
    shutil.copytree(B, d)
    fn(d)
    code, tail = run(d)
    out = {"case": name, "exit": code, "rejected": code != 0, "last": tail, "i": i}
    Path(f"/tmp/fmr-tamper-{i}.json").write_text(json.dumps(out))
    print(("REJECT " if code != 0 else "ACCEPT ") + name, flush=True)
    return 0 if code != 0 else 1


def aggregate(n):
    res = []
    for i in range(n):
        p = Path(f"/tmp/fmr-tamper-{i}.json")
        if p.exists():
            res.append(json.loads(p.read_text()))
    res.sort(key=lambda r: r["i"])
    rejected = sum(1 for r in res if r["rejected"])
    out = {"schema": "cain42.fmr.tamper.v1", "count": len(res), "rejected": rejected, "results": res}
    (A / "FMR_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    (B / "FMR_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(f"{rejected}/{len(res)} rejected")
    return 0 if rejected == len(res) and len(res) == n else 1


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--case":
        return one(int(sys.argv[2]))
    if len(sys.argv) >= 2 and sys.argv[1] == "--aggregate":
        return aggregate(int(sys.argv[2]))
    for i in range(len(build_cases())):
        one(i)
    return aggregate(len(build_cases()))


if __name__ == "__main__":
    sys.exit(main())
