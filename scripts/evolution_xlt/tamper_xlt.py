#!/usr/bin/env python3
"""XLT-1 tamper suite: mutate a copy of the bundle (re-signing where possible) and require the verifier to fail."""
from __future__ import annotations

import hashlib, json, shutil, subprocess, sys, tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/xlt/bundle"
KEY = ROOT / "artifacts/xlt/keys/xlt.pem"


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
    p = subprocess.run([sys.executable, str(d / "verify_xlt_offline.py"), str(d)], capture_output=True, text=True)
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
                          "ok": r.get("exit") != 0 and any(expect in x for x in (r.get("failed") or []))})

    def load(d, n):
        return json.loads((d / n).read_text())

    def dump(d, n, o):
        (d / n).write_text(json.dumps(o, indent=1, sort_keys=True))

    def m_row(d):
        x = load(d, "XLT1_ROWS.json")
        for r in x["hold_rows"]:
            if r["arm"] == "fixed":
                r["true_found"] = (r["true_found"] + 1) % 4
                break
        dump(d, "XLT1_ROWS.json", x)
    def m_hyp(d):
        x = load(d, "XLT1_RUN_REPORT.json"); k = "H4_gated_transfer_not_confirmed"
        x["hypotheses"][k]["supported"] = not x["hypotheses"][k]["supported"]; dump(d, "XLT1_RUN_REPORT.json", x)
    def m_pre(d):
        x = load(d, "XLT1_PREREGISTRATION.json"); x["design"]["sesoi"] = 0.5; dump(d, "XLT1_PREREGISTRATION.json", x)
    def m_verdict(d):
        x = load(d, "XLT1_RUN_REPORT.json"); x["verdict"] = "CROSS_LINEAGE_TRANSFER_SUPPORTED"; dump(d, "XLT1_RUN_REPORT.json", x)
    def m_salt(d):
        x = load(d, "SALTS.revealed.json"); x["salts"][0] = "0" * 32; dump(d, "SALTS.revealed.json", x)
    def m_dec(d):
        x = load(d, "XLT1_RUN_REPORT.json")
        for h in x["hypotheses"].values():
            if isinstance(h.get("decidability"), dict):
                h["decidability"]["mean"] += 0.5
                break
        dump(d, "XLT1_RUN_REPORT.json", x)
    def m_hr(d):
        x = load(d, "XLT1_HEADROOM.json"); s = sorted(x["per_salt"])[0]
        x["per_salt"][s]["splits"][0]["gain"] = 1.0; dump(d, "XLT1_HEADROOM.json", x)
    def m_hash(d):
        x = load(d, "MANIFEST.json"); k = sorted(x["files"])[0]; x["files"][k] = "0" * 64
        dump(d, "MANIFEST.json", x)
    def m_sig(d):
        x = load(d, "MANIFEST.json"); s = x["signature"]; x["signature"] = ("0" if s[0] != "0" else "1") + s[1:]
        dump(d, "MANIFEST.json", x)

    case("row", m_row, "every cell recomputes")
    case("hypothesis", m_hyp, "every hypothesis recomputes")
    case("prereg", m_pre, "prereg hash")
    case("verdict", m_verdict, "verdict")
    case("salt", m_salt, "salt commitment")
    case("decidability", m_dec, "decidability recomputes")
    case("headroom", m_hr, "headroom recomputes")
    case("manifest-hash", m_hash, "file hashes", reseal=False)
    case("signature", m_sig, "manifest signature", reseal=False)
    ok = sum(1 for c in cases if c["ok"])
    doc = {"schema": "cain42.xlt1.tamper.v1", "study": "XLT-1", "cases": cases, "passed": ok,
           "total": len(cases), "all_rejected": ok == len(cases)}
    (ROOT / "artifacts/xlt/XLT1_TAMPER_RESULTS.json").write_text(json.dumps(doc, indent=1))
    (B / "TAMPER_RESULTS.json").write_text(json.dumps(doc, indent=1))
    print(json.dumps(doc, indent=1))
    return 0 if doc["all_rejected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
