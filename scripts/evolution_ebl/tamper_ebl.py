#!/usr/bin/env python3
"""EBL tamper fixtures: every mutation is re-signed with the bundle key, then the auditor must fail."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/ebl"
B = A / "bundle"
PRIV = Path("/root/.cain-ebl/ebl_signing_key.pem")
VER = "verify_ebl_offline.py"
EX = {"EBL_MANIFEST.json", "EBL_SIGNED_BODY.json", "EBL_VERIFICATION_RESULTS.json",
      "EBL_TAMPER_RESULTS.json", "EBL_PUBLIC_CHECK.json", "MANIFEST.json", "MERKLE_ROOT.txt",
      "PUBLICATION.json", "EBL_OMEGA_SEAL.json", "EBL_PUBKEY.pem"}
TENANT, SEED = "cain42-ebl", "ebl"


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
    (d / "EBL_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def _read(p):
    return json.loads(p.read_text())


def _write(p, o):
    p.write_text(json.dumps(o, indent=1))


def _fix_memory(d):
    """Re-sign one mutated memory entry and re-chain the rest, so only semantic checks can catch it."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    mem = _read(d / "EBL_MEMORY.json")
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}|A0".encode()).digest())
    entries = mem["entries"]["salt1:LEDGER"]
    e = next(x for x in entries if x["kind"] == "attempt" and x["agent"] == "A0")
    e["value"]["attempts"] = int(e["value"]["attempts"]) + 1
    prev = ""
    for x in entries:
        x["prev"] = prev
        x["nonce"] = sha(canon({"agent": x["agent"], "kind": x["kind"], "key": x["key"],
                                "value": x["value"]}))[:16]
        body = canon({k: x[k] for k in ("seq", "tenant", "agent", "kind", "key", "value", "prev",
                                        "nonce", "created_at", "grants_authority", "executable")})
        x["sig"] = key.sign(body).hex() if x["agent"] == "A0" else x["sig"]
        # entries signed by other agents are left as-is; recompute the chain hash over the new body
        x["hash"] = sha(x["prev"].encode() + body + bytes.fromhex(x["sig"]))
        prev = x["hash"]
    _write(d / "EBL_MEMORY.json", mem)


def _sign_entry(d):
    """Mutate an entry's stored hash only (no re-sign): the chain check must catch it."""
    mem = _read(d / "EBL_MEMORY.json")
    e = mem["entries"]["salt2:TRUST"][0]
    e["hash"] = ("0" if e["hash"][0] != "0" else "1") + e["hash"][1:]
    _write(d / "EBL_MEMORY.json", mem)


MUT = {
    "verdict": ("EBL_RUN_REPORT.json", lambda o: o.update(
        {"verdict": "NOT_SUPPORTED" if o["verdict"] != "NOT_SUPPORTED" else "EXPERIMENT_BUDGET_LEDGER_SUPPORTED"})),
    "h1_verdict": ("EBL_RUN_REPORT.json", lambda o: o["hypotheses"]["H1_ledger_beats_static"].update(
        {"verdict": "NOT_SUPPORTED" if o["hypotheses"]["H1_ledger_beats_static"]["verdict"] == "SUPPORTED" else "SUPPORTED"})),
    "ledger_solved": ("EBL_RUN_REPORT.json", lambda o: o["measurements"]["salt1"]["LEDGER"].update({"solved": 999.0})),
    "static_attempts": ("EBL_RUN_REPORT.json", lambda o: o["measurements"]["salt2"]["STATIC"].update({"attempts": 999.0})),
    "trust_overdraft": ("EBL_RUN_REPORT.json", lambda o: o["measurements"]["salt1"]["TRUST"].update({"overdraft": 0.0})),
    "salt": ("SALTS.json", lambda o: o.update({"salt1": "0" * 64})),
    "row": ("EBL_ROWS.json", lambda o: o[0].update({"solved": int(o[0]["solved"]) + 5})),
    "row_overdraft": ("EBL_ROWS.json", lambda o: next(r for r in o if r["arm"] == "TRUST").update({"overdraft": 0})),
}


def run_case(name, tmp):
    d = Path(tmp) / name
    shutil.copytree(B, d, ignore=shutil.ignore_patterns("__pycache__"))
    if name == "missing_file":
        (d / "EBL_LIMITATIONS.md").unlink()
        # do not re-sign: the manifest must still declare the file it lost
    else:
        if name == "memory_semantic":
            _fix_memory(d)
        elif name == "memory_hash":
            _sign_entry(d)
        else:
            f, fn = MUT[name]
            o = _read(d / f)
            fn(o)
            _write(d / f, o)
        resign(d, load_key())
    p = subprocess.run([sys.executable, "-I", str(d / VER), str(d)], capture_output=True, text=True)
    rejected = p.returncode != 0
    detail = ""
    for line in p.stdout.splitlines():
        if '"failed"' in line:
            detail = line.strip().replace(" ", "")[:160]
            break
    if not detail:
        detail = (p.stderr or "")[-160:].replace("\n", " ")
    return {"mutation": name, "rejected": rejected, "detail": detail}


def main():
    names = list(MUT) + ["memory_semantic", "memory_hash", "missing_file"]
    with tempfile.TemporaryDirectory() as tmp:
        results = [run_case(n, tmp) for n in names]
    out = {"schema": "cain42.ebl.tamper.v1", "count": len(results),
           "rejected": sum(1 for r in results if r["rejected"]), "results": results}
    (A / "EBL_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    shutil.copy2(A / "EBL_TAMPER_RESULTS.json", B / "EBL_TAMPER_RESULTS.json")
    shutil.copy2(A / "EBL_TAMPER_RESULTS.json", ROOT / "docs/evolution-ebl/EBL_TAMPER_RESULTS.json")
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    sys.exit(main())
