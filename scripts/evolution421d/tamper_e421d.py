#!/usr/bin/env python3
"""E421-D tamper suite: every mutation must be rejected by the standalone auditor."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e421d"
B = A / "bundle"
P = Path("/root/.cain-e421d")
W = Path("/tmp/e421d-tamper")
EX = {"E421D_MANIFEST.json", "E421D_SIGNED_BODY.json", "E421D_VERIFICATION_RESULTS.json",
      "E421D_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E421D_OMEGA_SEAL.json"}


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
    k = serialization.load_pem_private_key((P / "e421d_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "E421D_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts and not x.name.endswith(("-wal", "-shm")))
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "E421D_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E421D_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def run(d):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e421d_offline.py"), str(d)], capture_output=True, text=True)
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
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["entries"][0].__setitem__("value", {"tampered": 1}))

    @c("memory entry deleted")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["entries"].pop(0))

    @c("sealed program altered")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["tasks"]["salt1"]["local_results"]["s2-0"].__setitem__("program", [0, 1]))

    @c("poison admission flipped")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["measurements"]["poison"]["admissions"][0].__setitem__("admitted", True))

    @c("library ops altered")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["libraries"]["full"][0].__setitem__("ops", [0, 1]))

    @c("verdict flipped")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))

    @c("preregistration edited")
    def _(d):
        p = d / "E421D_PREREGISTRATION.json"
        p.write_bytes(p.read_bytes() + b"\n")

    @c("unlisted extra file")
    def _(d):
        (d / "EXTRA_EVIDENCE.md").write_text("unlisted\n")

    @c("development curve altered")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["measurements"]["dev_curve"].__setitem__(1, 12))

    @c("fault drill flipped")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["measurements"]["fault_drill"]["salt1"].__setitem__("detected", False))

    @c("host parity flipped")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["tasks"]["salt1"]["host_results"]["vultr-a"]["s2-0"].__setitem__("ok", False))

    @c("sealed task target altered")
    def _(d):
        rw(d, "E421D_RUN_REPORT.json", lambda o: o["raw"]["tasks"]["salt2"]["tasks"][0].__setitem__("target", [0, 0, 0, 0, 0, 0]))

    out = []
    for n, fn in cases:
        if W.exists():
            shutil.rmtree(W)
        shutil.copytree(B, W)
        fn(W)
        if n != "unlisted extra file":
            resign(W)
        rc, tail = run(W)
        out.append({"case": n, "rejected": rc != 0, "tail": tail})
        print(n, "REJECTED" if rc != 0 else "ACCEPTED (BAD)", tail)
    ok = all(x["rejected"] for x in out)
    (A / "E421D_TAMPER_RESULTS.json").write_text(json.dumps(
        {"count": len(out), "rejected": sum(1 for x in out if x["rejected"]), "all_rejected": ok,
         "cases": out}, indent=1))
    print(f"{sum(1 for x in out if x['rejected'])}/{len(out)} rejected")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
