#!/usr/bin/env python3
"""E460-M tamper suite."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

R = Path(__file__).resolve().parents[2]
A = R / "artifacts/e460m"
B = A / "bundle"
P = Path("/root/.cain-e460m")
TMP = Path("/tmp/e460m-tamper")
EX = {"E460M_MANIFEST.json", "E460M_SIGNED_BODY.json", "E460M_VERIFICATION_RESULTS.json",
      "E460M_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E460M_OMEGA_SEAL.json", "E460M_PUBKEY.pem"}
SEED = "e460m"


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


def resign_cert(d):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|coordinator".encode()).digest())
    p = d / "E460M_CERTIFICATE.json"
    c = json.loads(p.read_text())
    c.pop("signature", None)
    c["certificate_sha256"] = sha(canon({k2: v for k2, v in c.items() if k2 != "certificate_sha256"}))
    c["signature"] = k.sign(canon({k2: v for k2, v in c.items() if k2 != "signature"})).hex()
    p.write_text(json.dumps(c, indent=1))
    rp = d / "E460M_RUN_REPORT.json"
    r = json.loads(rp.read_text())
    r["certificate"] = c
    rp.write_text(json.dumps(r, indent=1))


def resign_manifest(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((P / "e460m_signing_key.pem").read_bytes(), password=None)
    m = json.loads((d / "E460M_MANIFEST.json").read_text())
    m.pop("signature", None)
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    m["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    m["merkle_root"] = merkle(fs)
    (d / "E460M_SIGNED_BODY.json").write_bytes(canon(m))
    m["signature"] = k.sign(canon(m)).hex()
    (d / "E460M_MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def rw(d, n, fn):
    p = d / n
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def cases():
    C = []

    def c(n, resign=False):
        def de(fn):
            C.append((n, fn, resign))
            return fn
        return de

    @c("row rc altered")
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["rows"][0].__setitem__("rc", 1))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["rows"][0].__setitem__("rc", 1))
    @c("summary verified altered")
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["summary"].__setitem__("verified", 7))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["summary"].__setitem__("verified", 7))
    @c("verdict flipped")
    def _(d): rw(d, "E460M_RUN_REPORT.json", lambda o: o.__setitem__("verdict", "NOT_SUPPORTED"))
    @c("H1 verdict flipped")
    def _(d): rw(d, "E460M_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_clean_copy_verification"].__setitem__("verdict", "NOT_SUPPORTED"))
    @c("scope altered")
    def _(d): rw(d, "SCOPE.json", lambda o: o["bundles"][0].__setitem__("merkle_root", "00" * 32))
    @c("prereg altered")
    def _(d): rw(d, "E460M_PREREGISTRATION.json", lambda o: o.__setitem__("title", "tampered"))
    @c("certificate sha altered")
    def _(d): rw(d, "E460M_CERTIFICATE.json", lambda o: o.__setitem__("certificate_sha256", "00" * 32))
    @c("authority count altered")
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["summary"].__setitem__("authority_true_fields", 1))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["summary"].__setitem__("authority_true_fields", 1))
    @c("unlisted file added")
    def _(d): (d / "EXTRA.txt").write_text("x")
    @c("re-signed row rc", True)
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["rows"][0].__setitem__("rc", 1))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["rows"][0].__setitem__("rc", 1))
    @c("re-signed summary verified", True)
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["summary"].__setitem__("verified", 7))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["summary"].__setitem__("verified", 7))
    @c("re-signed authority count", True)
    def _(d):
        rw(d, "E460M_CERTIFICATE.json", lambda o: o["summary"].__setitem__("authority_true_fields", 1))
        rw(d, "E460M_RUN_REPORT.json", lambda o: o["certificate"]["summary"].__setitem__("authority_true_fields", 1))
    return C


def main():
    TMP.mkdir(parents=True, exist_ok=True)
    shutil.rmtree(TMP)
    TMP.mkdir(parents=True)
    out = {"schema": "cain42.e460m.tamper.v1", "count": 0, "rejected": 0, "cases": []}
    for name, fn, resign in cases():
        d = TMP / name.replace(" ", "_")
        shutil.copytree(B, d)
        fn(d)
        if resign:
            resign_cert(d)
            resign_manifest(d)
        p = subprocess.run([sys.executable, "-I", str(d / "verify_e460m_offline.py"), str(d)],
                           capture_output=True, text=True)
        rejected = p.returncode != 0
        out["count"] += 1
        out["rejected"] += int(rejected)
        out["cases"].append({"case": name, "rejected": rejected, "rc": p.returncode})
        print(("REJECTED " if rejected else "ACCEPTED ") + name)
    (A / "E460M_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(f"{out['rejected']}/{out['count']} rejected")
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
