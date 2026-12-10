# Legacy Single-File Prototype (v0.1 — Frozen)

This folder preserves the original `1.0`-era **single-file** CloudSentinel prototype that
preceded the current FastAPI + Next.js platform. It is kept for historical reference and
for the zero-dependency regression tests proving the analytical invariants below.

> **Do not build on this code.** Production work happens in [`backend/`](../../backend),
> [`frontend/`](../../frontend), and [`detection-rules/`](../../detection-rules).

## What it is

| File | Purpose |
| :--- | :--- |
| `app.py` | ~200-line standard-library HTTP server (SQLite persistence, `app.py` ingest/detect/report API). |
| `index.html` | The original hand-written HTML/CSS/JS console (no framework, no build step). |
| `identity_analysis.py` | The first bounded IAM fixture analyzer that later became `backend/app/services/identity/evaluator.py`. |

## Analytical invariants the prototype already respected

- **Explicit `Deny` wins.** A `Deny` statement on `*`/`*` is never reported as a broad allow.
- **Missing MFA is `unknown`, not `false`.** Omitted `MFAUsed` never produces an "MFA disabled" alert.
- **Only documented IAM condition operators are evaluated.** Unsupported operators are surfaced as partial rather than guessed.
- **Attack-path edges are `partial`.** Trust-based edges state that caller permission and conditions were not evaluated.

## Running the frozen prototype (optional)

```bash
cd legacy/prototype
python3 -m http.server 8080          # serves the original index.html + app.py API
python3 -m unittest discover -v      # 13 zero-dependency regression checks
```
