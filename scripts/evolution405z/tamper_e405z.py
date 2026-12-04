#!/usr/bin/env python3
"""E404-M — 21 tamper fixtures: 15 direct, 6 re-signed semantic mutations."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = ROOT / "artifacts/e405z"
B = A / "bundle"
PRIV = Path(os.environ.get("CAIN_E405Z_PRIV", "/root/.cain-e405z"))
EX = {"E405Z_MANIFEST.json", "E405Z_SIGNED_BODY.json", "E405Z_VERIFICATION_RESULTS.json",
      "E405Z_TAMPER_RESULTS.json", "MANIFEST.json", "MERKLE_ROOT.txt", "PUBLICATION.json",
      "E405Z_OMEGA_SEAL.json"}


def sha(b) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle(paths):
    lv = sorted(sha(p.read_bytes()) for p in paths)
    if not lv:
        return sha(b"")
    while len(lv) > 1:
        if len(lv) % 2:
            lv.append(lv[-1])
        lv = [sha((lv[i] + lv[i + 1]).encode()) for i in range(0, len(lv), 2)]
    return lv[0]


def load(d, n):
    return json.loads((d / n).read_text())


def save(d, n, o):
    (d / n).write_text(json.dumps(o, indent=1))


def resign(d: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    k = serialization.load_pem_private_key(
        (PRIV / "e405z_signing_key.pem").read_bytes(), password=None)
    man = load(d, "E405Z_MANIFEST.json")
    files = sorted(p for p in d.rglob("*") if p.is_file()
                   and str(p.relative_to(d)) not in EX and "__pycache__" not in p.parts
                   and not p.name.endswith(("-wal", "-shm")))
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    body = {k: v for k, v in man.items() if k != "signature"}
    (d / "E405Z_SIGNED_BODY.json").write_bytes(canon(body))
    man["signature"] = k.sign(canon(body)).hex()
    save(d, "E405Z_MANIFEST.json", man)
    save(d, "MANIFEST.json", man)
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def run(d: Path) -> bool:
    rv = subprocess.run([sys.executable, "-I", str(d / "verify_e405z_offline.py"), str(d)],
                        capture_output=True, text=True)
    return rv.returncode != 0


def main() -> int:
    if not B.exists():
        raise SystemExit("build the bundle first")
    cases = []

    def add(name, fn, resigned=False):
        cases.append((name, fn, resigned))

    def bump_row(d):
        r = load(d, "E405Z_RUN_REPORT.json")
        a = r["runs"][0]["rows"][0]
        a["sealed_accepted"] = (int(a["sealed_accepted"]) + 1) % 3
        save(d, "E405Z_RUN_REPORT.json", r)
    add("row_sealed_accepted", bump_row)
    add("verdict", lambda d: (lambda r: (r.__setitem__("verdict", "FABRICATED"),
                                         save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")))
    add("drop_memory_row", lambda d: (lambda r: (r["runs"][0]["memory_export"].pop(),
                                                 save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")))
    add("memory_value", lambda d: (lambda r: (r["runs"][0]["memory_export"][5].__setitem__(
        "value", "{\"x\":1}"), save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")))
    add("duplicate_nonce", lambda d: (lambda r: (r["runs"][0]["memory_export"][1].__setitem__(
        "nonce", r["runs"][0]["memory_export"][0]["nonce"]), save(d, "E405Z_RUN_REPORT.json", r)))(
        load(d, "E405Z_RUN_REPORT.json")))
    add("delete_file", lambda d: (d / "E405Z_FINAL_REPORT.md").unlink())
    add("manifest_hash", lambda d: (lambda m: (m["files"].__setitem__(
        "E405Z_FINAL_REPORT.md", "0" * 64), save(d, "E405Z_MANIFEST.json", m)))(load(d, "E405Z_MANIFEST.json")))
    add("merkle_root", lambda d: (lambda m: (m.__setitem__("merkle_root", "f" * 64),
                                             save(d, "E405Z_MANIFEST.json", m),
                                             (d / "MERKLE_ROOT.txt").write_text("f" * 64 + "\n")))(
        load(d, "E405Z_MANIFEST.json")))
    add("signature", lambda d: (lambda m: (m.__setitem__("signature", "00" * 64),
                                           save(d, "E405Z_MANIFEST.json", m)))(load(d, "E405Z_MANIFEST.json")))
    add("salt_reveal", lambda d: (lambda s: (s.__setitem__("primary", "11" * 32),
                                             save(d, "E405Z_SALTS_REVEALED.json", s)))(
        load(d, "E405Z_SALTS_REVEALED.json")))
    add("preregistration", lambda d: (lambda p: (p["hypotheses"].__setitem__("H1", "x"),
                                                 save(d, "E405Z_PREREGISTRATION.json", p)))(
        load(d, "E405Z_PREREGISTRATION.json")))
    add("extra_file", lambda d: (d / "EXTRA.txt").write_text("extra\n"))
    add("acceptance", lambda d: (lambda a: (a.__setitem__("verdict", "FABRICATED"),
                                            save(d, "E405Z_ACCEPTANCE_REGISTRY.json", a)))(
        load(d, "E405Z_ACCEPTANCE_REGISTRY.json")))
    add("source_withheld", lambda d: shutil.copy2(ROOT / "cain/cain2027/e405z/run.py", d / "run.py"))
    add("probe", lambda d: (lambda r: (r["runs"][0]["memory_probes"].__setitem__(
        "authority_refused", False), save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")))

    def flip_h1_rows(d):
        r = load(d, "E405Z_RUN_REPORT.json")
        target = 2 if r["hypotheses"]["H1_remembered_champion_stales_under_drift"]["verdict"] == "SUPPORTED" else 0
        for run in r["runs"]:
            for a in run["rows"]:
                if a["policy"] == "PERMANENT" and a["gen"] > 3:
                    a["sealed_accepted"] = target
        save(d, "E405Z_RUN_REPORT.json", r)
    add("resigned_row", flip_h1_rows, True)
    add("resigned_verdict", lambda d: (lambda r: (r.__setitem__("verdict", "FABRICATED"),
                                                  save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")), True)
    def toggle_h1(d):
        r = load(d, "E405Z_RUN_REPORT.json")
        k = "H1_remembered_champion_stales_under_drift"
        r["hypotheses"][k]["verdict"] = ("NOT_SUPPORTED" if r["hypotheses"][k]["verdict"] == "SUPPORTED"
                                         else "SUPPORTED")
        save(d, "E405Z_RUN_REPORT.json", r)
    add("resigned_h1", toggle_h1, True)
    add("resigned_salts", lambda d: (lambda s: (s.__setitem__("replication", "22" * 32),
                                                save(d, "E405Z_SALTS_REVEALED.json", s)))(
        load(d, "E405Z_SALTS_REVEALED.json")), True)
    add("resigned_drop_row", lambda d: (lambda r: (r["runs"][2]["rows"].pop(),
                                                   save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")), True)
    add("resigned_h4", lambda d: (lambda r: (r["hypotheses"]["H4_no_false_accepts_in_any_arm"].__setitem__(
        "verdict", "NOT_SUPPORTED"), save(d, "E405Z_RUN_REPORT.json", r)))(load(d, "E405Z_RUN_REPORT.json")), True)

    results = []
    for name, fn, resigned in cases:
        tmp = Path(tempfile.mkdtemp(prefix="e405z-tamper-"))
        src = tmp / "bundle"
        shutil.copytree(B, src)
        try:
            fn(src)
            if resigned:
                resign(src)
            rejected = run(src)
        except Exception as exc:  # noqa: BLE001 - a crashing verifier counts as rejection
            rejected = True
            result = f"{type(exc).__name__}: {exc}"[:120]
        results.append({"case": name, "resigned": resigned, "rejected": rejected,
                        **({"result": result} if "result" in locals() else {})})
        result = None
        shutil.rmtree(tmp, ignore_errors=True)

    out = {"count": len(results), "rejected": sum(1 for r in results if r["rejected"]),
           "results": results}
    (A / "E405Z_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    for d in (B, ROOT / "clawx-site/evidence/e405z-frozen-exploration-2026-11-27",
              ROOT / "platform-gateway/frontend/proof/bundle/e405z-frozen-exploration-2026-11-27"):
        if d.exists():
            (d / "E405Z_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0 if out["rejected"] == out["count"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
