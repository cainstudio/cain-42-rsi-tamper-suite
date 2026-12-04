#!/usr/bin/env python3
"""CGO tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/curriculum"
B = A / "bundle"
PRIV = Path("/root/.cain-cgo/cgo_signing_key.pem")
VER = "verify_curriculum_offline.py"
EX = {"CGO_MANIFEST.json", "CGO_SIGNED_BODY.json", "CGO_VERIFICATION_RESULTS.json",
      "CGO_TAMPER_RESULTS.json", "CGO_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "CGO_OMEGA_SEAL.json", "CGO_PUBKEY.pem"}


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


def load_key():
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)


def resign(d, k):
    fs = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                and "__pycache__" not in x.parts)
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in fs}
    man["merkle_root"] = merkle(fs)
    man.pop("signature", None)
    man["signature"] = k.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def mut_report(key, fn):
    def f(d):
        p = d / "CURRICULUM_RUN_REPORT.json"
        r = json.loads(p.read_text())
        fn(r)
        p.write_text(json.dumps(r, indent=1))
    return f


def mut_memory(key, fn):
    def f(d):
        p = d / "CURRICULUM_MEMORY.json"
        m = json.loads(p.read_text())
        fn(m)
        p.write_text(json.dumps(m, indent=1))
    return f


MUT = {
    "verdict": mut_report(None, lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "CURRICULUM_GOVERNED_RSI_SUPPORTED"})),
    "h1_flip": mut_report(None, lambda r: r["hypotheses"]["H1_curriculum_beats_random"].update({"verdict": "NOT_SUPPORTED"})),
    "curve": mut_report(None, lambda r: r["arms"]["salt1"]["UNLOCK"]["sealed_curve"][2].update({"solved": 1})),
    "library_size": mut_report(None, lambda r: r["arms"]["salt2"]["UNLOCK"].update({"library_size": 999})),
    "poison": mut_report(None, lambda r: r["arms"]["salt1"]["UNVERIFIED"].update({"poisoned": 0})),
    "row": mut_report(None, lambda r: r["arms"]["salt1"]["UNLOCK"]["rows"][0].update({"solved": not r["arms"]["salt1"]["UNLOCK"]["rows"][0]["solved"]})),
    "headline": mut_report(None, lambda r: r["design"].update({"model_calls": 99})),
    "memory_value": mut_memory(None, lambda m: m[0]["entries"][0].update({"value": {"tampered": True}})),
    "memory_seq": mut_memory(None, lambda m: m[0]["entries"][0].update({"seq": 9999})),
}


def main():
    k = load_key()
    res = {"count": 0, "rejected": 0, "cases": []}
    for name, fn in MUT.items():
        tmp = Path(tempfile.mkdtemp(prefix=f"cgo-tamper-{name}-"))
        d = tmp / "bundle"
        shutil.copytree(B, d)
        fn(d)
        resign(d, k)
        r = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
        ok = r.returncode != 0
        res["count"] += 1
        res["rejected"] += 1 if ok else 0
        res["cases"].append({"case": name, "rejected": ok, "rc": r.returncode,
                             "tail": (r.stdout.strip().splitlines() or [""])[-1][:200]})
        shutil.rmtree(tmp, ignore_errors=True)
    (A / "CGO_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"tamper": f"{res['rejected']}/{res['count']} rejected"}, indent=1))
    sys.exit(0 if res["rejected"] == res["count"] else 1)


if __name__ == "__main__":
    main()
