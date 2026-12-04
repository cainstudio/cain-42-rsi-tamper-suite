#!/usr/bin/env python3
"""E368A tamper suite: semantic mutations, re-signed with the bundle key, must all be rejected."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e368a"
B = A / "bundle"
PRIV = Path("/root/.cain-e368a")
WORK = Path("/tmp/e368a-tamper")
EX = {"E368A_MANIFEST.json", "E368A_SIGNED_BODY.json", "E368A_VERIFICATION_RESULTS.json",
      "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json", "E368A_OMEGA_SEAL.json",
      "E368A_TAMPER_RESULTS.json"}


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


def resign(d):
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key((PRIV / "e368a_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E368A_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX
                   and "__pycache__" not in x.parts)
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E368A_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E368A_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d, name, fn):
    p = d / name
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d, name):
    if name == "final_report_verdict":
        p = d / "E368A_FINAL_REPORT.md"
        v = json.loads((d / "E368A_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**",
                                           "**Preregistered verdict: COMMON_MODE_LIMIT_CONFIRMED.**", 1))
    elif name in ("add_source", "engine_leak"):
        (d / "run.py").write_text("# engine leak\n")
    elif name == "salt":
        rw(d, "E368A_SALT_REVEALED.json", lambda o: o["salts"].__setitem__("primary", "00" * 32))
    elif name == "row_chain":
        rw(d, "checkpoints/claim_chain.json", lambda o: o.__setitem__("head", "0" * 64))
    elif name == "chain_link":
        p = d / "checkpoints/claim_chain.jsonl"
        lines = p.read_text().splitlines()
        o = json.loads(lines[3])
        o["prev"] = "0" * 64
        lines[3] = json.dumps(o, sort_keys=True)
        p.write_text("\n".join(lines) + "\n")
    elif name == "manifest_signature":
        m = json.loads((d / "E368A_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E368A_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg":
        rw(d, "E368A_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "finding_hidden":
        rw(d, "E368A_RUN_REPORT.json", lambda o: o["finding"].__setitem__("episodes", 1))
    elif name == "finding_floor":
        rw(d, "E368A_RUN_REPORT.json", lambda o: o["finding"].__setitem__("law", "n < 2m"))
    elif name == "hypothesis_flip":
        rw(d, "E368A_RUN_REPORT.json",
           lambda o: (o["hypotheses"]["H3_common_fault_defeats"].__setitem__("verdict", "NOT_SUPPORTED"),
                      o.__setitem__("verdict", "COMMON_MODE_LIMIT_CONFIRMED")))
    elif name == "drop_row":
        rw(d, "E368A_RUN_REPORT.json", lambda o: o["sets"]["primary"]["rows"].pop())
    elif name == "model_calls":
        rw(d, "E368A_RUN_REPORT.json", lambda o: o["resources"].__setitem__("model_calls", 1))
    elif name == "row_field":
        rw(d, "E368A_RUN_REPORT.json",
           lambda o: o["sets"]["primary"]["rows"][0]["repair"].pop("verified"))
    elif name == "audit_rows":
        rw(d, "E368A_RUN_REPORT.json", lambda o: o["design"].__setitem__("audit_rows", 40))
    elif name == "exact_sound":
        def flip(o):
            for row in o["sets"]["primary"]["rows"]:
                if row["repair"]["verified"]:
                    row["repair"]["verified"] = False
                    break
        rw(d, "E368A_RUN_REPORT.json", flip)
    elif name == "public_summary_verdict":
        p = d / "E368A_PUBLIC_SUMMARY.md"
        v = json.loads((d / "E368A_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(v, "COMMON_MODE_LIMIT_CONFIRMED"))
    elif name == "raw_rows":
        rw(d, "E368A_RAW_ROWS.json", lambda o: o.pop())
    elif name == "acceptance":
        rw(d, "E368A_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("verdict", "COMMON_MODE_LIMIT_CONFIRMED"))
    else:
        raise SystemExit(f"unknown mutation {name}")


MUTATIONS = ["final_report_verdict", "engine_leak", "salt", "row_chain", "chain_link",
             "manifest_signature", "prereg", "finding_hidden", "finding_floor", "hypothesis_flip",
             "drop_row", "model_calls", "row_field", "audit_rows", "exact_sound",
             "public_summary_verdict", "raw_rows", "acceptance"]


def main():
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    out = []
    for name in MUTATIONS:
        d = WORK / name
        shutil.copytree(B, d)
        mutate(d, name)
        if name != "manifest_signature":
            resign(d)
        r = subprocess.run([sys.executable, "-I", str(d / "verify_e368a_offline.py"), str(d)],
                           capture_output=True, text=True)
        bad = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("FAIL")]
        ok = r.returncode != 0
        out.append({"mutation": name, "rejected": bool(ok),
                    "failures": (bad or ("nonzero exit: " + (r.stderr.strip().splitlines() or ["?"])[-1],))[:4]})
    res = {"schema": "cain42.e368a.tamper.v1", "evolution": "E368A",
           "count": len(out), "rejected": sum(1 for x in out if x["rejected"]), "results": out}
    (A / "E368A_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"rejected": res["rejected"], "count": res["count"],
                      "missed": [x["mutation"] for x in out if not x["rejected"]]}, indent=1))
    return 0 if res["rejected"] == len(out) else 1


if __name__ == "__main__":
    sys.exit(main())
