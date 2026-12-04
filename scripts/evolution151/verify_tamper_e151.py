#!/usr/bin/env python3
"""E151 tamper fixtures: each forgery applied to a copy of the bundle must make the offline verifier fail.
  python3 -I verify_tamper_e151.py <bundle_dir>   (prints JSON; exit 0 only if the clean bundle passes and every forgery fails)
"""
import json, shutil, subprocess, sys, tempfile
from pathlib import Path

B = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
V = B / "verify_e151_offline.py"


def edit_json(p, f):
    d = json.loads(p.read_text()); f(d); p.write_text(json.dumps(d, indent=1))


def flip_row(p):
    ls = p.read_text().splitlines(); r = json.loads(ls[0]); r["discovery"] = not r["discovery"]; ls[0] = json.dumps(r, sort_keys=True, separators=(",", ":")); p.write_text("\n".join(ls) + "\n")


def mem_break(p):
    edit_json(p, lambda d: d[next(iter(d))][-1].__setitem__("prev", "f" * 64) if d[next(iter(d))] else None)


FIX = {"flip_a_confirmation_discovery": ("confirm/confirmation_rows.jsonl", flip_row),
       "change_H1_verdict": ("analysis.json", lambda p: edit_json(p, lambda d: d["hypotheses"]["H1"].__setitem__("verdict", "SUPPORTED" if d["hypotheses"]["H1"]["verdict"] != "SUPPORTED" else "NOT_SUPPORTED"))),
       "promote_in_snapshot": ("e151-snapshot.json", lambda p: edit_json(p, lambda d: d.__setitem__("promotion", "PROMOTED" if d["promotion"] != "PROMOTED" else "NOT_PROMOTED"))),
       "edit_preregistration": ("preregistration.json", lambda p: edit_json(p, lambda d: d["confirmation"]["populations"].__setitem__("bool", 399))),
       "break_memory_chain": ("development/memory_chains.json", mem_break),
       "swap_frozen_arm": ("confirm/arms.json", lambda p: edit_json(p, lambda d: d["arms"]["A"].__setitem__("source_sha256", "0" * 64))),
       "hide_spend": ("development/api_ledger.jsonl", lambda p: p.write_text("".join(l + "\n" for l in p.read_text().splitlines()[1:])))}


def verify(d):
    return subprocess.run([sys.executable, "-I", str(d / "verify_e151_offline.py"), str(d)], capture_output=True, text=True).returncode == 0


res = {"baseline_passes": verify(B)}
for name, (rel, f) in FIX.items():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t) / "b"; shutil.copytree(B, d); f(d / rel); res[name] = "REJECTED" if not verify(d) else "ACCEPTED (BAD)"
res["all_rejected"] = all(v == "REJECTED" for k, v in res.items() if k not in ("baseline_passes",))
print(json.dumps(res, indent=1)); sys.exit(0 if res["baseline_passes"] and res["all_rejected"] else 1)
