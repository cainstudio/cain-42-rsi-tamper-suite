#!/usr/bin/env python3
"""E325 tamper suite."""
import hashlib, json, shutil, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e325"; B = A / "bundle"; PRIV = Path("/root/.cain-e325"); WORK = Path("/tmp/e325-tamper")
EX = {"E325_MANIFEST.json", "E325_SIGNED_BODY.json", "E325_VERIFICATION_RESULTS.json", "MANIFEST.json",
      "MERKLE_ROOT.txt", "PUBLICATION.json", "E325_OMEGA_SEAL.json", "E325_TAMPER_RESULTS.json"}


def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(paths):
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2: leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i+1]).encode()) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e325_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E325_MANIFEST.json").read_text()); man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and x.name not in EX and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}; man["merkle_root"] = merkle(files)
    (d / "E325_SIGNED_BODY.json").write_bytes(canon(man)); man["signature"] = k.sign(canon(man)).hex()
    (d / "E325_MANIFEST.json").write_text(json.dumps(man, indent=1)); (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def load(d, n): return json.loads((d / n).read_text())
def dump(d, n, o): (d / n).write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_text": open(d / "E325_FINAL_REPORT.md", "a").write("\nTampered.\n")
    elif name == "add_source": (d / "normalize.py").write_text("print('source leak')\n")
    elif name == "signature":
        m = load(d, "E325_MANIFEST.json"); s = m["signature"]; m["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
        dump(d, "E325_MANIFEST.json", m)
    elif name == "prereg":
        p = load(d, "E325_PREREGISTRATION.json"); p["limits"].append("tampered"); dump(d, "E325_PREREGISTRATION.json", p)
    elif name == "run_inv":
        e = load(d, "E325_REMEDIATION.json"); e["homes"]["cainstudio"]["run_inversions"] = 1; dump(d, "E325_REMEDIATION.json", e)
    elif name == "pair":
        e = load(d, "E325_REMEDIATION.json"); e["homes"]["clawx"]["e306_before_e307"] = False; dump(d, "E325_REMEDIATION.json", e)
    elif name == "idem":
        e = load(d, "E325_REMEDIATION.json"); e["homes"]["mcpgate"]["idempotent"] = False; dump(d, "E325_REMEDIATION.json", e)
    elif name == "inject":
        e = load(d, "E325_REMEDIATION.json"); e["homes"]["huggingface"]["injection_repaired"] = False; dump(d, "E325_REMEDIATION.json", e)
    elif name == "surface":
        r = load(d, "E325_RUN_REPORT.json"); r["hypotheses"]["H7_surface_intact"]["verdict"] = "NOT_SUPPORTED"; dump(d, "E325_RUN_REPORT.json", r)
    elif name == "verdict_flip":
        r = load(d, "E325_RUN_REPORT.json"); r["verdict"] = "DEFECTS_FOUND"; dump(d, "E325_RUN_REPORT.json", r)
        m = load(d, "E325_MANIFEST.json"); m["label"] = "DEFECTS_FOUND"; dump(d, "E325_MANIFEST.json", m)
    elif name == "headline":
        m = load(d, "E325_MANIFEST.json"); m["headline"]["run_inversions"] = 1; dump(d, "E325_MANIFEST.json", m)
    elif name == "external":
        dump(d, "E325_EXTERNAL_REVIEW_STATUS.json", {"status": "OBTAINED", "reviewer": "x"})
    else: raise ValueError(name)


SIGNED = {"run_inv", "pair", "idem", "inject", "surface", "verdict_flip", "headline"}
CASES = ["final_report_text", "add_source", "signature", "prereg", "run_inv", "pair", "idem", "inject",
         "surface", "verdict_flip", "headline", "external"]


def main():
    if WORK.exists(): shutil.rmtree(WORK)
    WORK.mkdir(parents=True); out = []
    for name in CASES:
        d = WORK / name; shutil.copytree(B, d); mutate(d, name)
        if name in SIGNED: resign(d)
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e325_offline.py"), str(d)], capture_output=True, text=True)
        rej = r.returncode != 0
        first = ""
        try:
            j = json.loads((r.stdout.strip().splitlines() or [""])[-1]); first = (j.get("failed") or [{}])[0].get("check", "")
        except Exception: pass
        out.append({"case": name, "rejected": rej, "first": first})
        print(name, "rejected" if rej else "ACCEPTED (BAD)", first)
    res = {"schema": "cain42.e325.tamper.v1", "count": len(out), "rejected": sum(1 for x in out if x["rejected"]),
           "all_rejected": all(x["rejected"] for x in out), "cases": out}
    (A / "E325_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"count": res["count"], "rejected": res["rejected"], "all_rejected": res["all_rejected"]}, indent=1))
    return 0 if res["all_rejected"] else 1


if __name__ == "__main__":
    sys.exit(main())
