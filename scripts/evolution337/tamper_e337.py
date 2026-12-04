#!/usr/bin/env python3
"""E337 tamper suite: every mutation must be rejected by the standalone verifier."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e337"
B = A / "bundle"
PRIV = Path("/root/.cain-e337")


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


def resign(b):
    from cryptography.hazmat.primitives import serialization
    p = PRIV / "e337_signing_key.pem"
    k = serialization.load_pem_private_key(p.read_bytes(), password=None)
    man = json.loads((b / "E337_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = [b / n for n in man["files"]]
    man["files"] = {n: sha((b / n).read_bytes()) for n in man["files"]}
    man["merkle_root"] = merkle(sorted(files))
    (b / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")
    man["signature"] = k.sign(canon(man)).hex()
    (b / "E337_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (b / "MANIFEST.json").write_text(json.dumps(man, indent=1))


def run(b):
    r = subprocess.run([sys.executable, "-I", str(b / "verify_e337_offline.py"), str(b)],
                       capture_output=True, text=True)
    return r.returncode, (r.stdout + r.stderr)[-500:]


def mutate(b, rel, fn, semantic=True):
    p = b / rel
    d = json.loads(p.read_text())
    fn(d)
    p.write_text(json.dumps(d, indent=1))
    if semantic:
        resign(b)


def main():
    tmp = Path(tempfile.mkdtemp(prefix="e337-tamper-"))
    cases = []
    fixtures = []

    def case(name, fn):
        fixtures.append((name, fn))

    def byte(d):
        p = d / "E337_RUN_REPORT.json"
        p.write_bytes(p.read_bytes() + b"\n")

    def bad_merkle(d):
        p = d / "MERKLE_ROOT.txt"
        p.write_text("0" * 64 + "\n")

    def source(d):
        (d / "cain/cain2027/e337").mkdir(parents=True)
        (d / "cain/cain2027/e337/run.py").write_text("# leaked\n")

    def cov(d):
        def f(x):
            r = x["sets"]["primary"]["rows"][0]
            r["coverage"]["GREEDY"]["missed_languages"] = 1
        mutate(d, "E337_RUN_REPORT.json", f)

    def sample_total(d):
        def f(x):
            r = x["sets"]["primary"]["rows"][0]
            r["coverage"]["SAMPLE_ONE"]["missed_languages"] = 0
        mutate(d, "E337_RUN_REPORT.json", f)

    def verdict(d):
        mutate(d, "E337_RUN_REPORT.json", lambda x: x.__setitem__("verdict", "NOT_SUPPORTED"))

    def hyp(d):
        mutate(d, "E337_RUN_REPORT.json",
               lambda x: x["hypotheses"]["H1_class_certificate_sound"].__setitem__("verdict", "NOT_SUPPORTED"))

    def truth(d):
        mutate(d, "E337_RUN_REPORT.json",
               lambda x: x["sets"]["primary"]["rows"][0]["truth"].__setitem__("accept", [True, True, True, True]))

    def cert(d):
        def f(x):
            r = x["sets"]["primary"]["rows"][0]
            c = r["certificates"]["GREEDY"]
            c[0] = "1" if c[0] != "1" else "0"
        mutate(d, "E337_RUN_REPORT.json", f)

    def salt(d):
        mutate(d, "E337_SALT_REVEALED.json",
               lambda x: x["salts"].__setitem__("primary", "00" * 32))

    def klass(d):
        mutate(d, "E337_CLASS_MANIFEST.json", lambda x: x.__setitem__("languages", 57067))

    def decoy(d):
        mutate(d, "E337_RUN_REPORT.json",
               lambda x: x["sets"]["primary"]["rows"][0]["decoy_runs"]["A"]["arms"]["GREEDY"]
               .__setitem__("accepted", True))

    for name, fn in (("file_byte", byte), ("bad_merkle", bad_merkle), ("engine_source", source),
                     ("coverage", cov), ("sample_total", sample_total), ("verdict", verdict),
                     ("hypothesis", hyp), ("truth_spec", truth), ("certificate_row", cert),
                     ("salt", salt), ("class_manifest", klass), ("decoy_audit", decoy)):
        case(name, fn)

    def one(item):
        name, fn = item
        d = tmp / name
        shutil.copytree(B, d)
        fn(d)
        rc, out = run(d)
        return {"name": name, "rejected": rc != 0,
                "detail": out.strip().splitlines()[-1][:200] if out.strip() else ""}

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as ex:
        cases = list(ex.map(one, fixtures))
    shutil.rmtree(tmp, ignore_errors=True)
    out = {"schema": "cain42.e337.tamper.v1", "count": len(cases),
           "rejected": sum(1 for c in cases if c["rejected"]), "cases": cases}
    (A / "E337_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"count": out["count"], "rejected": out["rejected"],
                      "all": all(c["rejected"] for c in cases)}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
