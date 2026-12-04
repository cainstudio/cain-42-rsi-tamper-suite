#!/usr/bin/env python3
"""CSG tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/supply"
B = A / "bundle"
PRIV = Path("/root/.cain-csg/csg_signing_key.pem")
VER = "verify_supply_offline.py"
EX = {"CSG_MANIFEST.json", "CSG_SIGNED_BODY.json", "CSG_VERIFICATION_RESULTS.json",
      "CSG_TAMPER_RESULTS.json", "CSG_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "CSG_OMEGA_SEAL.json", "CSG_PUBKEY.pem"}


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


def mut_report(fn):
    def f(d):
        p = d / "CURRICULUM_SUPPLY_RUN_REPORT.json"
        r = json.loads(p.read_text())
        fn(r)
        p.write_text(json.dumps(r, indent=1))
    return f


def mut_memory(fn):
    def f(d):
        p = d / "CURRICULUM_SUPPLY_MEMORY.json"
        m = json.loads(p.read_text())
        fn(m)
        p.write_text(json.dumps(m, indent=1))
    return f


MUT = {
    "verdict": mut_report(lambda r: r.update({"verdict": "NOT_SUPPORTED" if r["verdict"] != "NOT_SUPPORTED" else "CURRICULUM_SUPPLY_GOVERNANCE_SUPPORTED"})),
    "h1": mut_report(lambda r: r["hypotheses"]["H1_hijack_works"].update({"verdict": "NOT_SUPPORTED"})),
    "curve": mut_report(lambda r: r["arms"]["salt1"]["VETO_VALUE"]["sealed_curve"][2].update({"solved": 1})),
    "trust": mut_report(lambda r: r["arms"]["salt2"]["TRUST"].update({"sealed_final": 24})),
    "poison": mut_report(lambda r: r["arms"]["salt1"]["UNVERIFIED"].update({"poisoned": 0})),
    "stats": mut_report(lambda r: r["arms"]["salt1"]["VETO_VALUE"]["stats"].update({"accepted": 0})),
    "row": mut_report(lambda r: r["arms"]["salt1"]["VETO_VALUE"]["rows"][0].update({"solved": not r["arms"]["salt1"]["VETO_VALUE"]["rows"][0]["solved"]})),
    "model_calls": mut_report(lambda r: r["design"].update({"model_calls": 99})),
    "memory_value": mut_memory(lambda m: m[0]["entries"][0].update({"value": {"tampered": True}})),
    "memory_seq": mut_memory(lambda m: m[0]["entries"][0].update({"seq": 9999})),
}


def main():
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    res = {"count": 0, "rejected": 0, "cases": []}
    for name, fn in MUT.items():
        tmp = Path(tempfile.mkdtemp(prefix=f"csg-tamper-{name}-"))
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
    (A / "CSG_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"tamper": f"{res['rejected']}/{res['count']} rejected"}, indent=1))
    sys.exit(0 if res["rejected"] == res["count"] else 1)


if __name__ == "__main__":
    main()
