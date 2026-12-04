#!/usr/bin/env python3
"""Tamper suite for ARCX-2 (re-signed semantic mutations)."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/arcx2/bundle"
KEY = ROOT / "artifacts/arcx2/keys/arcx2.pem"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(hashes):
    layer = [bytes.fromhex(h) for h in sorted(hashes)]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            a = layer[i]
            b = layer[i + 1] if i + 1 < len(layer) else a
            nxt.append(hashlib.sha256(b"\x00" + a + b"\x01").digest())
        layer = nxt
    return layer[0].hex() if layer else hashlib.sha256(b"").hexdigest()


def resign(d):
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    m = json.loads((d / "MANIFEST.json").read_text())
    fs = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in
                ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    m["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in fs}
    m["merkle_root"] = merkle([sha(p.read_bytes()) for p in fs])
    m["signature"] = k.sign(canon({a: b for a, b in m.items() if a != "signature"})).hex()
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1, sort_keys=True))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def run(d):
    p = subprocess.run([sys.executable, "-I", str(d / "verify_arcx2_offline.py"), str(d)],
                       capture_output=True, text=True)
    try:
        body = json.loads(p.stdout[p.stdout.rindex("{"):])
    except Exception:
        body = {"failed": ["NO_JSON"]}
    body["exit"] = p.returncode
    return body


def main():
    cases = []

    def case(name, mut, expect, reseal=True):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td) / "b"
            shutil.copytree(B, d)
            mut(d)
            if reseal:
                resign(d)
            r = run(d)
            cases.append({"case": name,
                          "ok": r.get("exit") != 0 and any(expect in f for f in (r.get("failed") or [])),
                          "failed": r.get("failed")})

    def L(d, n):
        return json.loads((d / n).read_text())

    def W(d, n, o):
        (d / n).write_text(json.dumps(o, indent=1, sort_keys=True))

    def m_h(d):
        x = L(d, "ARCX2_SEALED_RUN_REPORT.json")
        x["hypotheses"]["H1_OBJ_gt_RAW_cell"]["mean"] = 0.2
        W(d, "ARCX2_SEALED_RUN_REPORT.json", x)

    def m_v(d):
        x = L(d, "ARCX2_SEALED_RUN_REPORT.json")
        x["verdict"] = "OBJECT_CENTRIC_SUPPORTED"
        W(d, "ARCX2_SEALED_RUN_REPORT.json", x)

    def m_h2(d):
        x = L(d, "ARCX2_SEALED_RUN_REPORT.json")
        x["hypotheses"]["H2_OBJ_gt_RANDOM_cell"]["mean"] = 0.25
        W(d, "ARCX2_SEALED_RUN_REPORT.json", x)

    def m_row(d):
        x = L(d, "ARCX2_SEALED_ROWS.json")
        x[0]["cell"] = 1.0
        W(d, "ARCX2_SEALED_ROWS.json", x)

    def m_sesoi(d):
        x = L(d, "ARCX2_PREREGISTRATION.json")
        x["sesoi"] = 0.001
        W(d, "ARCX2_PREREGISTRATION.json", x)

    def m_man(d):
        x = L(d, "MANIFEST.json")
        k = sorted(x["files"])[0]
        x["files"][k] = "0" * 64
        W(d, "MANIFEST.json", x)

    case("h1", m_h, "H1 mean")
    case("verdict", m_v, "verdict")
    case("h2", m_h2, "H2 mean")
    case("row", m_row, "H1 mean")
    case("sesoi", m_sesoi, "prereg hash")
    case("manifest", m_man, "manifest file hashes", reseal=False)
    out = {"cases": cases, "rejected": sum(1 for c in cases if c["ok"]), "total": len(cases)}
    print(json.dumps(out, indent=1))
    (B / "TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    return 0 if all(c["ok"] for c in cases) else 1


if __name__ == "__main__":
    raise SystemExit(main())
