# CAIN-42 — the tamper suite

**CAIN-42 is an AGI–RSI research organism on a Byzantine trust fabric.**

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**

The mutations each evidence bundle was tested against, including re-signed semantic edits. It shows the difference between a hash that detects a byte change and a verifier that detects a lie.

This repository is a **file-level dossier**: it copies the matching files out of every OMEGA-ALLOWED bundle (or the line named above), preserving the bundle name in the path. Each file's SHA-256 and source bundle are in [INDEX.json](INDEX.json). The sealed bundle remains the evidence; these files are for reading and re-analysis.

- 175 files from 169 bundles
- [INDEX.json](INDEX.json) — bundle, seal, path, SHA-256, bytes
- Nothing is rewritten. A file that fails its own bundle's manifest is still copied as-is; it is the bundle verifier, not this repository, that decides.

**AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL**
