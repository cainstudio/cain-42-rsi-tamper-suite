"""E167 tamper fixtures: each mutates one thing in a copy of the bundle and the offline verifier must reject it."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B = ROOT / "artifacts/e167/bundle"


def _edit_jsonl(p, fn):
    rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    fn(rows)
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))


def _resign(d):
    """Re-hash the manifest after a content edit (an attacker without the key): signature must then fail."""
    import hashlib
    man = json.loads((d / "E167_MANIFEST.json").read_text())
    for f in man["files"]:
        man["files"][f] = hashlib.sha256((d / f).read_bytes()).hexdigest()
    L = sorted(man["files"].values())
    while len(L) > 1:
        if len(L) % 2:
            L.append(L[-1])
        L = [hashlib.sha256((L[i] + L[i + 1]).encode()).hexdigest() for i in range(0, len(L), 2)]
    man["merkle_root"] = L[0]
    (d / "E167_MANIFEST.json").write_text(json.dumps(man, indent=1))


def fixtures():
    c0 = "raw/campaign_00"
    return {
        "quality_inflated": lambda d: _edit_jsonl(d / c0 / "sealed.jsonl", lambda r: r[0].update(quality=min(1.0, r[0]["quality"] + 0.3))),
        "choice_swapped": lambda d: _edit_jsonl(d / c0 / "sealed.jsonl", lambda r: r[[i for i, x in enumerate(r) if x["arm"] == "P0"][0]].update(choice="K10")),
        "budget_exceeded": lambda d: _edit_jsonl(d / c0 / "sealed.jsonl", lambda r: r[0].update(used=r[0]["budget"] + 5)),
        "api_ledger_edited": lambda d: (lambda p: p.write_text(p.read_text().replace('"usd": 0.', '"usd": 9.', 1)))(d / "E167_API_LEDGER.jsonl"),
        "row_deleted": lambda d: _edit_jsonl(d / c0 / "sealed.jsonl", lambda r: r.pop(0)),
        "answer_key_edited": lambda d: (lambda k: ((d / "keys/answer_key.json").write_text(json.dumps(
            {u: (dict(v, h=[1.0] * len(v["h"])) if i == 0 else v) for i, (u, v) in enumerate(k.items())}))))(json.loads((d / "keys/answer_key.json").read_text())),
        "verdict_flipped": lambda d: (lambda p: p.write_text(json.dumps(dict(json.loads(p.read_text()), verdicts=dict(json.loads(p.read_text())["verdicts"], H4="SUPPORTED")))))(d / "E167_STATISTICAL_ANALYSIS.json"),
        "prereg_edited": lambda d: (lambda p: p.write_text(p.read_text().replace('"mde": 0.02', '"mde": 0.001')))(d / "E167_PREREGISTRATION.json"),
        "gate_log_edited": lambda d: (lambda p: p.write_text(p.read_text().replace('"ALLOW"', '"DENY"', 1)))(d / "raw/mcpgate_log.jsonl"),
        "resigned_without_key": lambda d: (_edit_jsonl(d / c0 / "sealed.jsonl", lambda r: r[0].update(quality=1.0)), _resign(d)),
        "source_smuggled": lambda d: ((d / "raw/extra.py").write_text("def select(problem, adm, reports, rng):\n    pass\n"), _resign(d)),
    }


def main():
    res = {}
    for name, fn in fixtures().items():
        d = Path(tempfile.mkdtemp(prefix="e167-tamper-")) / "b"
        shutil.copytree(B, d)
        try:
            fn(d)
        except Exception as e:  # noqa: BLE001
            res[name] = {"rejected": False, "error": f"fixture failed: {e}"}
            continue
        v = subprocess.run([sys.executable, "-I", str(d / "verify_e167_offline.py"), str(d)], capture_output=True, text=True)
        fails = [l for l in v.stdout.splitlines() if l.startswith("FAIL")]
        res[name] = {"rejected": v.returncode != 0, "failed_checks": [l.split()[1] for l in fails][:6]}
        shutil.rmtree(d.parent, ignore_errors=True)
    clean = subprocess.run([sys.executable, "-I", str(B / "verify_e167_offline.py"), str(B)], capture_output=True, text=True)
    out = {"fixtures": res, "all_rejected": all(v["rejected"] for v in res.values()), "untampered_passes": clean.returncode == 0,
           "n": len(res)}
    (ROOT / "artifacts/e167/E167_TAMPER_RESULTS.json").write_text(json.dumps(out, indent=1))
    print(json.dumps({k: v["rejected"] for k, v in res.items()}), "all_rejected", out["all_rejected"], "clean", out["untampered_passes"])
    return 0 if out["all_rejected"] and out["untampered_passes"] else 1


if __name__ == "__main__":
    sys.exit(main())
