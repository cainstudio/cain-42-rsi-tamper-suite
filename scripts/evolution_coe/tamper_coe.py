#!/usr/bin/env python3
"""Re-signed semantic tamper suite for the COE-1 bundle: every mutation must be rejected."""
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
ROOT = Path(__file__).resolve().parents[2]; B = ROOT / "artifacts/coe/bundle"
sha = lambda b: hashlib.sha256(b).hexdigest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
K = serialization.load_pem_private_key(Path("/root/.cain-coe/coe_bundle_key.pem").read_bytes(), password=None)


def resign(d):
    man = json.loads((d / "MANIFEST.json").read_text())
    man["files"] = {f: sha((d / f).read_bytes()) for f in man["files"] if (d / f).exists()}
    leaves = [sha(f"{k}:{v}".encode()) for k, v in sorted(man["files"].items())]
    while len(leaves) > 1:
        leaves = [sha((leaves[i] + (leaves[i + 1] if i + 1 < len(leaves) else leaves[i])).encode()) for i in range(0, len(leaves), 2)]
    man["merkle_root"] = leaves[0]; man.pop("signature", None); man["signature"] = K.sign(canon(man)).hex()
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1)); (d / "MERKLE_ROOT.txt").write_text(leaves[0] + "\n")


def jmut(f, fn):
    def m(d):
        o = json.loads((d / f).read_text()); fn(o); (d / f).write_text(json.dumps(o, indent=1)); resign(d)
    return m


def setp(o, path, v):
    for p in path[:-1]:
        o = o[p]
    o[path[-1]] = v


CASES = {
 "verdict_flip": jmut("COE_RUN_REPORT.json", lambda o: o.update(verdict="NOT_SUPPORTED")),
 "hypothesis_flip": jmut("COE_RUN_REPORT.json", lambda o: setp(o, ["hypotheses", "H1_process_plateau", "pass"], False)),
 "row_sealed": jmut("COE_RUN_REPORT.json", lambda o: setp(o, ["lineages", "L0", "PROC", 3, "rows", 0, "sealed"], 0.0)),
 "family_mean": jmut("COE_RUN_REPORT.json", lambda o: setp(o, ["lineages", "L1", "PROC", 3, "sealed_by_family", "PXD"], 0.99)),
 "memory_payload": jmut("L2_entries.json", lambda o: setp(o, [3, "payload", "sealed_mean_main"], 0.5)),
 "salt_swap": jmut("SALTS.revealed.json", lambda o: setp(o, ["salts", "L0"], "0" * 36)),
 "prereg_edit": jmut("COE_PREREGISTRATION.json", lambda o: o.update(verdict_rule="anything")),
 "coevo_curve_inflate_proc": jmut("COE_RUN_REPORT.json", lambda o: setp(o, ["lineages", "L2", "PROC", 3, "sealed_by_family", "PXD"], 1.0)),
 "unlisted_file": lambda d: (d / "EXTRA.json").write_text("{}"),
 "missing_file": lambda d: ((d / "L0_entries.json").unlink(), None),
 "bad_signature": lambda d: (lambda m: ((d / "MANIFEST.json").write_text(json.dumps({**m, "signature": "00" * 64}))))(json.loads((d / "MANIFEST.json").read_text())),
}
res = {}
for name, fn in CASES.items():
    d = Path(tempfile.mkdtemp()) / "b"; shutil.copytree(B, d); fn(d)
    p = subprocess.run([sys.executable, "-I", str(d / "verify_coe_offline.py"), str(d)], capture_output=True, text=True)
    res[name] = "REJECTED" if p.returncode != 0 else "ACCEPTED"
ok = all(v == "REJECTED" for v in res.values())
out = {"cases": res, "rejected": sum(v == "REJECTED" for v in res.values()), "total": len(res), "ok": ok}
(ROOT / "artifacts/coe/COE_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1)); print(json.dumps(out, indent=1))
