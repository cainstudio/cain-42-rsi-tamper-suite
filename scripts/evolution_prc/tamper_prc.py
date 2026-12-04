#!/usr/bin/env python3
"""PRC tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/prc"
B = A / "bundle"
PRIV = Path("/root/.cain-prc/prc_signing_key.pem")
VER = "verify_prc_offline.py"
EX = {"PRC_MANIFEST.json", "PRC_SIGNED_BODY.json", "PRC_VERIFICATION_RESULTS.json",
      "PRC_TAMPER_RESULTS.json", "PRC_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "PRC_OMEGA_SEAL.json", "PRC_PUBKEY.pem"}
SEED = "prc"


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
    (d / "PRC_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rd(p):
    return json.loads(p.read_text())


def wr(p, o):
    p.write_text(json.dumps(o, indent=1))


def fix_contract(d):
    """Edit a contract's theta after the fact and re-chain the store, so only semantics can catch it."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem = rd(d / "PRC_MEMORY.json")
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|contract".encode()).digest())
    entries = mem["entries"]["salt1"]
    prev = ""
    for e in entries:
        if e["kind"] == "contract" and e["key"] == "0":
            e["value"]["theta"] = 0.50
        e["prev"] = prev
        e["nonce"] = sha(canon({"agent": e["agent"], "kind": e["kind"], "key": e["key"],
                                "value": e["value"]}))[:16]
        body = canon({k: e[k] for k in ("seq", "tenant", "agent", "kind", "key", "value", "prev",
                                        "nonce", "created_at", "grants_authority", "executable")})
        if e["agent"] == "contract":
            e["sig"] = key.sign(body).hex()
        e["hash"] = sha(e["prev"].encode() + body + bytes.fromhex(e["sig"]))
        prev = e["hash"]
    wr(d / "PRC_MEMORY.json", mem)


MUT = {
    "verdict": ("PRC_RUN_REPORT.json", lambda o: o.update(
        {"verdict": "NOT_SUPPORTED" if o["verdict"] != "NOT_SUPPORTED" else "EXPERIMENT_CONTRACT_SUPPORTED"})),
    "h1": ("PRC_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_contract_controls_false_promotions"].update(
        {"verdict": "NOT_SUPPORTED"})),
    "contract_false": ("PRC_RUN_REPORT.json", lambda o: o["measurements"]["salt1"]["CONTRACT"].update(
        {"false_promotion_rate": 0.5})),
    "none_false": ("PRC_RUN_REPORT.json", lambda o: o["measurements"]["salt2"]["NONE"].update(
        {"false_promotion_rate": 0.0})),
    "salt": ("SALTS.json", lambda o: o.update({"salt1": "0" * 64})),
    "row": ("PRC_ROWS.json", lambda o: o[0]["arms"]["CONTRACT"].update(
        {"promote": not o[0]["arms"]["CONTRACT"]["promote"]})),
    "row_theta": ("PRC_ROWS.json", lambda o: o[3]["arms"]["CONTRACT"].update({"theta": 0.5})),
    "draws": ("PRC_ROWS.json", lambda o: o[5].update({"draws": "0" * 60})),
}


def run_case(name, tmp):
    d = Path(tmp) / name
    shutil.copytree(B, d, ignore=shutil.ignore_patterns("__pycache__"))
    if name == "missing_file":
        (d / "PRC_LIMITATIONS.md").unlink()
    else:
        if name == "memory_contract":
            fix_contract(d)
        else:
            f, fn = MUT[name]
            o = rd(d / f)
            fn(o)
            wr(d / f, o)
        resign(d, load_key())
    p = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
    rejected = p.returncode != 0
    detail = ""
    for line in p.stdout.splitlines():
        if '"failed"' in line:
            detail = line.strip().replace(" ", "")[:160]
            break
    return {"mutation": name, "rejected": rejected, "detail": detail}


def main():
    names = list(MUT) + ["memory_contract", "missing_file"]
    with tempfile.TemporaryDirectory() as tmp:
        results = [run_case(n, tmp) for n in names]
    out = {"schema": "cain42.prc.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "results": results}
    (A / "PRC_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    shutil.copy2(A / "PRC_TAMPER_RESULTS.json", B / "PRC_TAMPER_RESULTS.json")
    shutil.copy2(A / "PRC_TAMPER_RESULTS.json", ROOT / "docs/evolution-prc/PRC_TAMPER_RESULTS.json")
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
