#!/usr/bin/env python3
"""E432-A tamper suite: 8 semantic mutations, re-signed where applicable."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = Path(sys.argv[1]).resolve()
KEYD = Path("/root/.cain-e432a")


def sha(b): return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def merkle(leaves):
    level = [bytes.fromhex(x) for x in leaves]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            a = level[i]; b = level[i + 1] if i + 1 < len(level) else a
            nxt.append(hashlib.sha256(a + b).digest())
        level = nxt
    return level[0].hex()


def key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex((KEYD / "study.key").read_text().strip()))


def resign(d: Path):
    m = json.loads((d / "E432A_EVIDENCE_MANIFEST.json").read_text())
    names = [n for n in m["files"] if (d / n).is_file()]
    m["files"] = {n: sha((d / n).read_bytes()) for n in names}
    leaves = [m["files"][n] for n in sorted(m["files"])]
    m["merkle_root"] = merkle(leaves)
    m["public_key"] = key().public_key().public_bytes_raw().hex()
    body = {k: m[k] for k in ("schema", "evolution", "created_at", "files", "merkle_root", "public_key")}
    m["signature"] = key().sign(canon(body)).hex()
    (d / "E432A_EVIDENCE_MANIFEST.json").write_text(json.dumps(m, indent=1) + "\n")


def run(d: Path):
    r = subprocess.run([sys.executable, "-I", str(d / "verify_e432a_offline.py"), str(d)],
                       capture_output=True, text=True, timeout=120)
    return r.returncode, (r.stdout.strip().splitlines() or [""])[-1]


def mutate(name, fn, resigned=True):
    tmp = Path(tempfile.mkdtemp(prefix="e432a-tamper-"))
    d = tmp / "b"
    shutil.copytree(SRC, d)
    fn(d)
    if resigned:
        resign(d)
    code, last = run(d)
    shutil.rmtree(tmp, ignore_errors=True)
    return {"mutation": name, "rejected": code != 0, "verifier_last": last[:200]}


def main():
    results = []
    def edit_report(d, fn):
        p = d / "E432A_RUN_REPORT.json"; r = json.loads(p.read_text()); fn(r); p.write_text(json.dumps(r, indent=1, sort_keys=True) + "\n")
    def verdict(r): r["verdict"] = "ADAPTIVE_POISON_SUPPORTED"
    def h1(r): r["hypotheses"]["H1_verified_integrity"]["verdict"] = "NOT_SUPPORTED"
    def head(r): r["headline"]["trusted_poison_admitted"] = 0
    def curve(r): r["headline"]["verified_salt1"] = [0, 0, 0]
    results.append(mutate("verdict", lambda d: edit_report(d, verdict)))
    results.append(mutate("H1", lambda d: edit_report(d, h1)))
    results.append(mutate("headline_trust", lambda d: edit_report(d, head)))
    results.append(mutate("sealed_curve", lambda d: edit_report(d, curve)))
    def mem_value(d):
        p = d / "E432A_MEMORY.jsonl"; lines = p.read_text().splitlines()
        rows = [json.loads(x) for x in lines if x.strip()]; rows[0]["value"]["x"] = 1
        p.write_text("\n".join(json.dumps(x, sort_keys=True) for x in rows) + "\n")
    results.append(mutate("memory_value", mem_value))
    def mem_sig(d):
        p = d / "E432A_MEMORY.jsonl"; rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
        rows[0]["sig"] = "0" * len(rows[0]["sig"])
        p.write_text("\n".join(json.dumps(x, sort_keys=True) for x in rows) + "\n")
    results.append(mutate("memory_signature", mem_sig))
    def drop(d):
        (d / "E432A_PUBKEYS.json").unlink()
    results.append(mutate("missing_file", drop, resigned=False))
    def extra(d):
        (d / "UNLISTED.txt").write_text("unlisted\n")
    results.append(mutate("extra_file", extra))
    out = {"schema": "cain42.e432a.tamper.v1", "count": len(results),
           "rejected": sum(1 for x in results if x["rejected"]), "results": results}
    (SRC / "E432A_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({"rejected": out["rejected"], "count": out["count"]}, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
