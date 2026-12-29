# Facial Recognition Blueprint v6.0 — Forensic Case Management & CV Tracker

> **Repository:** [Jaskiratkaur912/facial_recognition](https://github.com/Jaskiratkaur912/facial_recognition)  
> **Active Tracker Sheet:** [Facial Recognition Blueprint v6.0 - Team Sheet & Tracker V11 (CV Split)](https://docs.google.com/spreadsheets/d/1d0dKKn7QTE0wskaoyfzrC8G7uaOyoHXTq4K0Xndviqo/edit?gid=1898449523#gid=1898449523)  
> **Reference Blueprint:** `Facial_Recognition_Blueprint_v8_Consolidated` (aligned to Blueprint v6.0 requirements: FR-01 to FR-11, Add-On A, NFR 4.3, STRIDE)

---

## 1. Project Overview & Guardrails

This project implements a **privacy-first, offline-capable forensic case management and multi-view facial analysis system**. Rather than relying on unverified cloud APIs or black-box suspect identification, it enforces strict cryptographic hygiene, role-based access control, deterministic derivatives, and auditable erasure workflows.

### Non-Negotiable Blueprint Guardrails
* **No 1:N suspect ID or embedding matching** in metadata search flows.
* **No AI-restored faces** in matching/comparison workflows.
* **No imputation of missing keypoints** — occluded or low-confidence landmarks must be explicitly flagged as `Unreliable`.
* **Fail closed on auth, ACL, and checksum mismatches** — never leak unauthorized case data or filesystem paths.
* **Loopback-only API binding (`127.0.0.1`)** for local execution.

---

## 2. Current Repository Baseline (Phase 1 Wrap-Up)

* **Present in repo:**
  * `database/` & `data/` — SQLite/SQLCipher schema and initialization scripts.
  * `vector_storage/` & `scripts/` — Vector indexing and HNSW/storage helpers.
  * `photo_vault/` & `example_usage.py` — Vault storage, verified working PNG reads, and erasure hooks.
  * `audit_log/` — HMAC-chained audit logging and reconciliation support.
  * `ingest/` & `tests/` — Batch importer CLI and hardened unit tests.
* **Remaining to close Phase 1 & merge to `main`:**
  * Complete `auth/` (BCrypt/PBKDF2, CSRF, session timeout/lockout, RBAC + `owner_user_id` ACL).
  * Wire persisted `raw_sha256_hash` duplicate checks, DB/vector purges on erasure, and `ErasureReceipt` / `ErasureIncompleteError` audit records.
  * Add `tests/test_phase1_e2e.py`, update `.gitignore`, create `main`, and merge `feat/phase1-photo-vault`.

---

## 3. Team Operating Model (6 Members, 2-Person Slots, CV Split)

Only **3–4 members** are expected to carry heavy critical-path engineering, while **2–3 members** take isolated, non-blocking tasks. Every slot has a **2-member primary pair** plus backup coverage:

* **One PR = One Folder** for flex contributors (do not edit `photo_vault/`, `audit_log/`, `database/`, or `vision/` directly).
* **48-Hour Fallback Rule:** If a flex/optional task slips past 48 hours of its target, core members ship a minimal stub (e.g., plain JSON report or feature-flagged bot).
* **3-Core UI Fallback:** If frontend capacity is constrained, demo via FastAPI `/docs` or a minimal Streamlit view.

### Slot Tracker (V11 — CV Split)

| Slot | Primary Pair | Backup Coverage | Blueprint Req. | Phase | Folders / Files | Key Tasks | Issue | Blocks Others? | Fallback / Guardrail | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Slot A — Auth RBAC & Loopback API** | Member 1, Member 2 | Member 3, Member 5 | FR-01, FR-02, FR-09 | Phase 1 & 4 | `auth/`, `api/`, `tests/test_phase1_e2e.py` | Bind FastAPI to `127.0.0.1`; BCrypt/PBKDF2 + CSRF + session timeout/lockout; RBAC (`Admin`/`Operator`/`Reviewer`) + `owner_user_id` ACL; wire DB/vector/vault/audit E2E; merge to `main` | Issue #1 / #2 / #5 | Yes | Fail closed on auth/ACL; keep `photo_vault/` untouched | Active |
| **Slot B1 — Face Localisation & Offline Models** | Member 1, Member 3 | Member 2, Member 6 | FR-04 | Phase 2A | `vision/models_registry.py`, `vision/detector.py` | Checksum-verified offline models (`safetensors`/`weights_only=True`); CPU MediaPipe face localisation; network-isolated worker; handle 0-face/corrupt inputs | Issue #3A | Yes | Fail loud on model checksum mismatch; keep `photo_vault/` untouched | Active |
| **Slot B2 — Landmarks, Ratios & 6-Dim Quality** | Member 3, Member 4 | Member 1, Member 2 | FR-05, FR-06, FR-07 | Phase 2B | `vision/landmarks.py`, `vision/geometry.py`, `vision/quality.py` | MediaPipe Face Landmarker; normalised geometric ratios (no imputation; `Unreliable` flag on occlusion); 6-dim quality triage (`Good`/`Fair`/`Poor`); `<3s`/img CPU | Issue #3B | Yes | Never impute missing keypoints; flag occluded views `Unreliable` | Queued |
| **Slot C — Enhancement & ACL Metadata Search** | Member 2, Member 4 | Member 1, Member 6 | FR-08, FR-09, Add-On A | Phase 3 | `enhancement/`, `search/` | Deterministic CLAHE & bilateral/NLM derivatives with HMAC + watermark; ACL-scoped metadata search by UUID/view/quality/date; sanitise FTS5 operators (`*`, `NEAR`, `OR`, `NOT`, `^`) | Issue #4 | Yes | No 1:N suspect ID or embedding matching; no AI-restored faces | Queued |
| **Slot D — Web Dashboard & Escaped PDF Reports** | Member 4, Member 5 | Member 2, Member 6 | FR-10 | Phase 5 | `frontend/`, `reports/` | Authenticated local web UI on `127.0.0.1`; multi-view gallery (incomplete views allowed); quality & landmark overlays; HTML-escaped PDF export (XSS/SSRF-safe) | Issue #6 | Medium | Minimal UI or escaped HTML templates if PDF slips | Queued |
| **Slot E — Hardened Telegram Bot & Hygiene** | Member 5, Member 6 | Member 2, Member 3 | FR-11, NFR/STRIDE | Phase 5 & 6 | `telegram_bot/`, `.gitignore`, `README.md`, `.github/workflows/ci.yml` | Verify `X-Telegram-Bot-Api-Secret-Token` & monotonic `update_id`; whitelist `user_id` + single-use OTP; immediate `deleteMessage`; opaque intake UUID; `.gitignore` & CI | Issue #7 | No | 48-hr fallback rule; keep bot optional behind feature flag | Queued |
| **Slot F — Tests, Benchmarks & STRIDE Audit** | Member 6, Member 1 | Member 3, Member 4 | NFR 4.3, STRIDE | Phase 6 | `tests/`, `scripts/benchmark.py`, `docs/SECURITY_CHECKLIST.md` | Verify `<3s`/img CPU & WAL mode; test XSS/SSRF/IDOR/path traversal/decompression bombs; verify SQLCipher AES-256 + OS Keyring + HMAC audit chain | Issue #8 | No | 48-hr fallback rule; ship core `unittest` report if deck slips | Queued |

---

## 4. Per-Member Roles, Tasks & Completion Checklist

### Importance Ranking
1. **Member 1 (You)** — Widest critical path across Auth RBAC cleanup + E2E wiring (Slot A) and CV Chunk 1 (Slot B1).
2. **Member 2** — Second most core: co-owns Slot A (loopback API & E2E gating) and leads Slot C (deterministic derivatives + sanitised FTS5 search).
3. **Member 3** — Close CV partner: anchors CV Chunks 1–2 (`landmarks.py`, `geometry.py`) and backs up Phase 6 verification.
4. **Member 4** — Bridges CV quality triage (Slot B2), search UI support (Slot C), and dashboard/PDF reporting (Slot D).
5. **Member 5 (Flex)** — Repo hygiene, CI, docs, and feature-flagged Telegram bot hardening.
6. **Member 6 (Flex)** — Benchmarks, STRIDE/security test suite, and checklist documentation.

### Member Checklist Matrix (Spreadsheet Checkboxes)

| Member | Track | Primary Slots | T1 | T2 | T3 | T4 | T5 | T6 | Completion | Notes |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Member 1 (Priyanshu Roy)** | Core | Slot A, Slot B1 | [x] | [ ] | [ ] | [ ] | [ ] | [ ] | 17% | Active on auth cleanup + CV Chunk 1 (models/detector) |
| **Member 2** | Core | Slot A, Slot C | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | 0% | Waits on Member 1 auth contract; leads API & search |
| **Member 3** | Core | Slot B1, Slot B2 | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | 0% | Active CV Chunk 2 (landmarks/ratios) + Slot F checks |
| **Member 4** | Core | Slot B2, Slot C, Slot D | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | 0% | Active CV Chunk 3 (6-dim quality) + UI/PDFs |
| **Member 5** | Flex | Slot D, Slot E | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | 0% | 48-hr fallback rule; optional Telegram bot |
| **Member 6** | Flex | Slot E, Slot F | [ ] | [ ] | [ ] | [ ] | [ ] | [ ] | 0% | Do not edit core modules |

---

## 5. CV / ML Chunk Handoff Contracts

1. **Chunk 1 → Chunk 2:** Read sanitised PNG bytes strictly via `PhotoVault.read_working_verified()`; pass bounding boxes and confidence scores to `vision/landmarks.py`.
2. **Chunk 2 → Chunk 3:** Pass landmark coordinates and per-keypoint occlusion/visibility masks so `vision/quality.py` computes 6-dimension triage (`Good`/`Fair`/`Poor`) without re-running detection.

---

## 6. Local Setup, Verification & Hygiene

```bash
# 1. Create & activate virtual environment
python -m venv .venv
source .venv/bin/activate  # or .venv\Scriptsctivate on Windows

# 2. Install dependencies
pip install -r requirements.txt

# 3. Initialize audit key (OS Keyring / env provider)
python scripts/init_audit_key.py

# 4. Run unit & integration tests
python -m unittest discover -s tests -v
```

### Required `.gitignore` Exclusions
Ensure the following artifacts are never committed:
* `erasure_journal/`, `audit/`, `*.hmac.log`, `*.jsonl`
* `*checkpoint*.json`, `*import_report*.json`, `*verify_report*.json`
* `models/` (pinned offline weights verified via SHA-256)
* `.env`, `vault/`, OS keyring dumps
