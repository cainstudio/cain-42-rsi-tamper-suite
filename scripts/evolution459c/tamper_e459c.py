#!/usr/bin/env python3
"""E458-P tamper suite."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e459c"
B = A / "bundle"
P = Path("/root/.cain-e459c")
TMP = Path("/tmp/e459c-tamper")
EX = {"E459C_MANIFEST.json", "E459C_SIGNED_BODY.json", "E459C_VERIFICATION_RESULTS.json",
      "E459C_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E459C_OMEGA_SEAL.json", "E459C_PUBKEY.pem"}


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
    k = serialization.load_pem_private_key((P / "e459c_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "E459C_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "E459C_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E459C_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def cases():
    C = []

    def c(n, resign_it=False):
        def de(fn):
            C.append((n, fn, resign_it))
            return fn
        return de

    @c("row sufficient flipped")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["rows"][0].__setitem__("sufficient", False))
    @c("mean support altered")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["salts"]["salt1"].__setitem__("mean_contrast", 48.0))
    @c("verdict flipped")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    @c("H1 verdict flipped")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_sufficient_minimal"].__setitem__("verdict", "NOT_SUPPORTED"))
    @c("salt altered")
    def _(d): rw(d, "SALTS.json", lambda o: o.__setitem__("salt1", "00" * 32))
    @c("prereg altered")
    def _(d): rw(d, "E459C_PREREGISTRATION.json", lambda o: o.__setitem__("title", "tampered"))
    @c("memory entry value altered")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["raw_entries"][0].__setitem__("value", {"tampered": 1}))
    @c("memory entry deleted")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["raw_entries"].pop(0))
    @c("random mean altered")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["salts"]["salt1"].__setitem__("mean_random_reproduction", 0.9))
    @c("governance bool flipped")
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["governance"]["salt1"].__setitem__("chain_ok", False))
    @c("unlisted file added")
    def _(d): (d / "EXTRA.txt").write_text("x")
    @c("re-signed verdict flip", True)
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    @c("re-signed row flip", True)
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["rows"][5].__setitem__("sufficient", False))
    @c("re-signed mean flip", True)
    def _(d): rw(d, "E459C_RUN_REPORT.json", lambda o: o["salts"]["salt1"].__setitem__("mean_contrast", 48.0))
    return C


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(TMP)
    TMP.mkdir(parents=True)
    out = {"schema": "cain42.e459c.tamper.v1", "count": 0, "rejected": 0, "cases": []}
    for name, fn, resign_it in cases():
        d = TMP / name.replace(" ", "_")
        shutil.copytree(B, d)
        fn(d)
        if resign_it:
            resign(d)
        p = subprocess.run([sys.executable, "-I", str(d / "verify_e459c_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = p.returncode != 0
        out["count"] += 1
        out["rejected"] += int(rejected)
        out["cases"].append({"case": name, "rejected": rejected, "rc": p.returncode})
        print(("REJECTED " if rejected else "ACCEPTED ") + name)
    (A / "E459C_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(f"{out['rejected']}/{out['count']} rejected")
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
