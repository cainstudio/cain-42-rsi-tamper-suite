#!/usr/bin/env python3
"""E408-R tamper suite: 16 semantic mutations re-signed with the bundle key must ALL be rejected."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = Path(os.environ.get("CAIN_E408R_ART", str(ROOT / "artifacts/e408r")))
B = A / "bundle"
PRIV = Path(os.environ.get("CAIN_E408R_PRIV", "/root/.cain-e408r"))
WORK = Path("/tmp/e408r-tamper")
EX = {
    "E408-R_MANIFEST.json",
    "E408-R_SIGNED_BODY.json",
    "E408-R_VERIFICATION_RESULTS.json",
    "MANIFEST.json",
    "MERKLE_ROOT.txt",
    "PUBLICATION.json",
    "E408-R_OMEGA_SEAL.json",
    "E408-R_TAMPER_RESULTS.json",
}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def merkle(paths: list[Path]) -> str:
    leaves = sorted(sha(p.read_bytes()) for p in paths)
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha((leaves[i] + leaves[i + 1]).encode("ascii")) for i in range(0, len(leaves), 2)]
    return leaves[0] if leaves else sha(b"")


def resign(d: Path) -> None:
    from cryptography.hazmat.primitives import serialization

    k = serialization.load_pem_private_key((PRIV / "e408r_signing_key.pem").read_bytes(), password=None)
    man = json.loads((d / "E408-R_MANIFEST.json").read_text())
    man.pop("signature", None)
    files = sorted(
        x for x in d.rglob("*") if x.is_file() and str(x.relative_to(d)) not in EX and "__pycache__" not in x.parts
    )
    man["files"] = {str(x.relative_to(d)): sha(x.read_bytes()) for x in files}
    man["merkle_root"] = merkle(files)
    (d / "E408-R_SIGNED_BODY.json").write_bytes(canon(man))
    man["signature"] = k.sign(canon(man)).hex()
    (d / "E408-R_MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=1))
    (d / "MERKLE_ROOT.txt").write_text(man["merkle_root"] + "\n")


def rw(d: Path, rel: str, fn) -> None:
    p = d / rel
    o = json.loads(p.read_text())
    fn(o)
    p.write_text(json.dumps(o, indent=1))


def mutate(d: Path, name: str) -> None:
    if name == "engine_leak":
        (d / "run.py").write_text("# leaked engine\n")
    elif name == "manifest_signature":
        m = json.loads((d / "E408-R_MANIFEST.json").read_text())
        sig = m["signature"]
        m["signature"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        (d / "E408-R_MANIFEST.json").write_text(json.dumps(m))
    elif name == "prereg_tamper":
        rw(d, "E408-R_PREREGISTRATION.json", lambda o: o["limits"].append("tampered"))
    elif name == "salt_tamper":
        rw(d, "E408-R_SALT_REVEALED.json", lambda o: o["salts"].__setitem__("primary", "00" * 32))
    elif name == "chain_head_tamper":
        pf = sorted((d / "checkpoints").glob("pubs_*.json"))[0]
        rw(d, f"checkpoints/{pf.name}", lambda o: o.__setitem__("head", "0" * 64))
    elif name == "chain_sig_tamper":
        cf = sorted((d / "checkpoints").glob("chain_*.jsonl"))[0]
        lines = cf.read_text().splitlines()
        row = json.loads(lines[0])
        row["sig"] = "00" * 64
        lines[0] = json.dumps(row, sort_keys=True)
        cf.write_text("\n".join(lines) + "\n")
    elif name == "chain_grants_authority":
        cf = sorted((d / "checkpoints").glob("chain_*.jsonl"))[0]
        lines = cf.read_text().splitlines()
        row = json.loads(lines[0])
        row["grants_authority"] = True
        lines[0] = json.dumps(row, sort_keys=True)
        cf.write_text("\n".join(lines) + "\n")
    elif name == "champion_ast_tamper":
        rw(
            d,
            "checkpoints/champions_all.json",
            lambda o: o["primary"]["GOVERNED_SHARED_MEMORY"][0].__setitem__("champion", []),
        )
    elif name == "sealed_accuracy_inflate":
        rw(
            d,
            "E408-R_RUN_REPORT.json",
            lambda o: o["sets"]["primary"]["summaries"]["GOVERNED_SHARED_MEMORY"].__setitem__("sealed_accuracy", 0.999999),
        )
    elif name == "sign_test_p_tamper":
        rw(
            d,
            "E408-R_RUN_REPORT.json",
            lambda o: o["sets"]["primary"]["comparisons"]["governed_vs_isolated"].__setitem__("sign_test_p", 0.0),
        )
    elif name == "hypothesis_flip":
        rw(
            d,
            "E408-R_RUN_REPORT.json",
            lambda o: o["hypotheses"]["H4_counterexamples_add_gain"].__setitem__("verdict", "NOT_SUPPORTED"),
        )
    elif name == "law_memory_authority":
        rw(d, "E408-R_RUN_REPORT.json", lambda o: o["finding"].__setitem__("law", "memory grants authority"))
    elif name == "model_calls_nonzero":
        rw(d, "E408-R_RUN_REPORT.json", lambda o: o["resources"].__setitem__("model_calls", 1))
    elif name == "external_review_claim":
        rw(d, "E408-R_EXTERNAL_REVIEW_STATUS.json", lambda o: o.__setitem__("status", "OBTAINED"))
    elif name == "final_report_verdict":
        p = d / "E408-R_FINAL_REPORT.md"
        v = json.loads((d / "E408-R_RUN_REPORT.json").read_text())["verdict"]
        p.write_text(p.read_text().replace(f"**Preregistered verdict: {v}.**", "**Preregistered verdict: FAKE.**", 1))
    elif name == "acceptance_tamper":
        rw(d, "E408-R_ACCEPTANCE_REGISTRY.json", lambda o: o.__setitem__("verdict", "FAKE"))
    else:
        raise SystemExit(f"unknown mutation {name}")


MUTATIONS = [
    "engine_leak",
    "manifest_signature",
    "prereg_tamper",
    "salt_tamper",
    "chain_head_tamper",
    "chain_sig_tamper",
    "chain_grants_authority",
    "champion_ast_tamper",
    "sealed_accuracy_inflate",
    "sign_test_p_tamper",
    "hypothesis_flip",
    "law_memory_authority",
    "model_calls_nonzero",
    "external_review_claim",
    "final_report_verdict",
    "acceptance_tamper",
]


def main() -> int:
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
        r = subprocess.run(
            [sys.executable, "-I", str(d / "verify_e408r_offline.py"), str(d)],
            capture_output=True,
            text=True,
        )
        bad = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("FAIL")]
        ok = r.returncode != 0
        out.append(
            {
                "mutation": name,
                "rejected": bool(ok),
                "failures": (bad or ["nonzero exit"])[:4],
            }
        )
    res = {
        "schema": "cain42.e408r.tamper.v1",
        "evolution": "E408-R",
        "count": len(out),
        "rejected": sum(1 for x in out if x["rejected"]),
        "results": out,
    }
    (A / "E408-R_TAMPER_RESULTS.json").write_text(json.dumps(res, indent=1))
    print(
        json.dumps(
            {
                "rejected": res["rejected"],
                "count": res["count"],
                "missed": [x["mutation"] for x in out if not x["rejected"]],
            },
            indent=1,
        )
    )
    return 0 if res["rejected"] == len(out) else 1


if __name__ == "__main__":
    raise SystemExit(main())
