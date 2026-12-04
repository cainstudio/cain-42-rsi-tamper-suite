#!/usr/bin/env python3
"""SIA-7F tamper suite: a mutated or re-signed bundle must be rejected."""
from __future__ import annotations
import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/sia7f/bundle"
KEY = ROOT / "artifacts/sia7f/keys/sia7f.pem"


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def resign(d):
    k = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
    m = json.loads((d / "MANIFEST.json").read_text())
    fs = sorted(p for p in d.rglob("*") if p.is_file() and p.name not in
                ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    m["files"] = {str(p.relative_to(d)): sha(p.read_bytes()) for p in fs}
    m["merkle_root"] = merkle(fs)
    m["signature"] = k.sign(canon({a: b for a, b in m.items() if a != "signature"})).hex()
    (d / "MANIFEST.json").write_text(json.dumps(m, indent=1, sort_keys=True))
    (d / "MERKLE_ROOT.txt").write_text(m["merkle_root"] + "\n")


def run(d):
    p = subprocess.run([sys.executable, str(d / "verify_sia7f_offline.py"), str(d)], capture_output=True, text=True)
    try:
        body = json.loads(p.stdout)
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
            cases.append({"case": name, "expected": expect, "failed": r.get("failed"),
                          "ok": r.get("exit") != 0 and expect in (r.get("failed") or [])})

    def load(d, n):
        return json.loads((d / n).read_text())

    def dump(d, n, o):
        (d / n).write_text(json.dumps(o, indent=1, sort_keys=True))

    def m_row(d):
        x = load(d, "SIA7F_ROWS.json")
        x["rows"][0]["true_found"] = 3
        dump(d, "SIA7F_ROWS.json", x)

    def m_hyp(d):
        x = load(d, "SIA7F_RUN_REPORT.json")
        h = x["hypotheses"]["H2_F2_beats_rank1"]
        h["supported"] = not h["supported"]
        dump(d, "SIA7F_RUN_REPORT.json", x)

    def m_pre(d):
        x = load(d, "SIA7F_PREREGISTRATION.json")
        x["design"]["mp_margin"] = 1.1
        dump(d, "SIA7F_PREREGISTRATION.json", x)

    def m_verdict(d):
        x = load(d, "SIA7F_RUN_REPORT.json")
        x["verdict"] = "TRANSFER_PROVEN"
        dump(d, "SIA7F_RUN_REPORT.json", x)

    def m_dec(d):
        x = load(d, "SIA7F_RUN_REPORT.json")
        k = sorted(x["decidability"])[0]
        x["decidability"][k]["mean"] += 0.5
        dump(d, "SIA7F_RUN_REPORT.json", x)

    def m_diag(d):
        x = load(d, "SIA7F_RUN_REPORT.json")
        x["diagnostic"]["vs_sia6_F2"]["mean"] = 0.5
        dump(d, "SIA7F_RUN_REPORT.json", x)

    def m_salt(d):
        x = load(d, "SALTS.revealed.json")
        x["salts"][0] = "0" * 32
        dump(d, "SALTS.revealed.json", x)

    def m_hash(d):
        x = load(d, "MANIFEST.json")
        k = sorted(x["files"])[0]
        x["files"][k] = "0" * 64
        dump(d, "MANIFEST.json", x)

    def m_sig(d):
        x = load(d, "MANIFEST.json")
        s = x["signature"]
        x["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
        dump(d, "MANIFEST.json", x)

    case("row", m_row, "every cell recomputes")
    case("hypothesis", m_hyp, "H2_F2_beats_rank1")
    case("prereg", m_pre, "prereg hash")
    case("verdict", m_verdict, "verdict")
    case("decidability", m_dec, "decidability recomputes")
    case("diagnostic", m_diag, "diagnostic recomputes")
    case("salt", m_salt, "salt commitment")
    case("manifest-hash", m_hash, "file hashes", reseal=False)
    case("signature", m_sig, "manifest signature", reseal=False)
    ok = sum(1 for c in cases if c["ok"])
    doc = {"schema": "cain42.sia7f.tamper.v1", "study": "SIA-7F", "cases": cases,
           "passed": ok, "total": len(cases), "all_rejected": ok == len(cases)}
    (ROOT / "artifacts/sia7f/SIA7F_TAMPER_RESULTS.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))
    return 0 if doc["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
