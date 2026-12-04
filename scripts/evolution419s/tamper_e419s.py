#!/usr/bin/env python3
"""E419-S tamper suite: every mutation must be rejected by the standalone auditor."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e419s"
B = A / "bundle"
P = Path("/root/.cain-e419s")
W = Path("/tmp/e419s-tamper")
EX = {"E419S_MANIFEST.json", "E419S_SIGNED_BODY.json", "E419S_VERIFICATION_RESULTS.json",
      "E419S_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E419S_OMEGA_SEAL.json", "E419S_PUBKEY.pem"}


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
    k = serialization.load_pem_private_key((P / "e419s_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "E419S_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts and not x.name.endswith(("-wal", "-shm")))
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "E419S_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E419S_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e419s_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def main():
    cases = []

    def c(n):
        def de(fn):
            cases.append((n, fn))
            return fn
        return de

    @c("memory entry value altered")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["raw"]["entries"][0].__setitem__("value", {"tampered": 1}))

    @c("memory entry deleted")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json", lambda o: o["raw"]["entries"].pop(0))

    @c("sealed solved count altered")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["arms"]["SHARED_16_salt1"]["sealed"]["salt1"]["best"].__setitem__("solved4", 39))

    @c("stored library macro removed")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["arms"]["SHARED_16_salt1"]["library"].pop(sorted(o["arms"]["SHARED_16_salt1"]["library"])[0]))

    @c("verdict flipped")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))

    @c("one hypothesis flipped")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["hypotheses"]["H2_gap_grows_with_team"].__setitem__("verdict", "NOT_SUPPORTED"))

    @c("salt altered")
    def _(d):
        rw(d, "SALTS.json", lambda o: o.__setitem__("salt1", "00" * 32))

    @c("prereg altered")
    def _(d):
        rw(d, "E419S_PREREGISTRATION.json", lambda o: o.__setitem__("title", "tampered"))

    @c("unlisted file added")
    def _(d):
        (d / "EXTRA.txt").write_text("x")

    @c("nodedup library claim altered")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["arms"]["NODEDUP_16_salt1"].__setitem__("final_library",
                                                         o["arms"]["SHARED_16_salt1"]["final_library"]))

    @c("re-signed verdict flip")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
        resign(d)

    @c("re-signed sealed count")
    def _(d):
        rw(d, "E419S_RUN_REPORT.json",
           lambda o: o["arms"]["SOLO_1_salt1"]["sealed"]["salt1"]["best"].__setitem__("solved4", 39))
        resign(d)

    if not B.exists():
        print("no bundle")
        return 1
    results = []
    for name, fn in cases:
        if W.exists():
            shutil.rmtree(W)
        shutil.copytree(B, W)
        fn(W)
        code, tail = run(W)
        results.append({"case": name, "exit": code, "rejected": code != 0, "last": tail})
        print(("REJECT " if code != 0 else "ACCEPT ") + name)
    rejected = sum(1 for r in results if r["rejected"])
    out = {"schema": "cain42.e419s.tamper.v1", "count": len(results), "rejected": rejected,
           "results": results}
    (A / "E419S_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    (B / "E419S_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(f"{rejected}/{len(results)} rejected")
    return 0 if rejected == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
