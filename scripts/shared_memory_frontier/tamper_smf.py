#!/usr/bin/env python3
"""SMF tamper suite: every mutation is re-signed so only the semantic checks can catch it."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/shared-memory-frontier"
B = A / "bundle"
P = Path("/root/.cain-smf")
W = Path("/tmp/smf-tamper")
EX = {"SMF_MANIFEST.json", "SMF_SIGNED_BODY.json", "SMF_VERIFICATION_RESULTS.json",
      "SMF_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "SMF_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((P / "smf_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "SMF_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts and not x.name.endswith(("-wal", "-shm")))
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "SMF_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "SMF_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_smf_offline.py"), str(d)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:]


def main():
    cases = []

    def c(n):
        def de(fn):
            cases.append((n, fn))
            return fn
        return de

    @c("verdict changed")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))

    @c("hypothesis flipped")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["hypotheses"]["H3_deep_frontier"].__setitem__("verdict", "NOT_SUPPORTED"))

    @c("sealed result flipped")
    def _(d):
        def f(o):
            r = o["raw"]["evaluated"]["salt1"]["FULL"]["L5"][0]
            r["ok"] = not r["ok"]
        rw(d, "SMF_RUN_REPORT.json", f)

    @c("count inflated")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["measurements"]["counts"]["salt1"]["FULL"].__setitem__("L5", 99))

    @c("churn loss hidden")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["measurements"]["churn"]["salt1"].__setitem__("memory_loss", 14))

    @c("poison admission flipped")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["measurements"]["poison"]["admissions"][0].__setitem__("admitted", True))

    @c("memory entry ops altered")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["raw"]["entries"][0]["value"].__setitem__("ops", [5, 5]))

    @c("memory entry deleted")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["raw"]["entries"].pop(10))

    @c("admission decision flipped")
    def _(d):
        def f(o):
            for e in o["raw"]["entries"]:
                if e["kind"] == "admission":
                    e["value"]["admitted"] = not e["value"]["admitted"]
                    return
        rw(d, "SMF_RUN_REPORT.json", f)

    @c("frontier length changed")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["measurements"]["composition_length"].__setitem__("5", 32))

    @c("salt commitment changed")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["salts_commitment"].__setitem__("salt1", "0" * 64))

    @c("sealed task target altered")
    def _(d):
        rw(d, "SMF_RUN_REPORT.json", lambda o: o["raw"]["bands"]["salt1"]["bands"]["L2"][0].__setitem__(
            "target", [1, 2, 3, 4, 5, 6]))

    rejected = 0
    results = []
    if W.exists():
        shutil.rmtree(W)
    for name, fn in cases:
        d = W / name.replace(" ", "-")
        shutil.copytree(B, d)
        fn(d)
        resign(d)
        code, tail = run(d)
        ok = code != 0
        rejected += int(ok)
        results.append({"case": name, "rejected": ok, "tail": tail})
        print(("REJECTED " if ok else "ACCEPTED ") + name)
    out = {"schema": "cain42.smf.tamper.v1", "count": len(cases), "rejected": rejected,
           "all_rejected": rejected == len(cases), "cases": results}
    (A / "SMF_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    shutil.copy2(A / "SMF_TAMPER_RESULTS.json", B / "SMF_TAMPER_RESULTS.json")
    print(json.dumps({"rejected": rejected, "count": len(cases)}))
    return 0 if rejected == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
