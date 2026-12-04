# VoxGuard AI — Technical Report

**Submission Header:** Problem 4: AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Divyansh Raj
**Institution & Roll Identifier:** [College Name | Roll Number]
**GitHub Repository Link:** https://github.com/rajdivyansh965/yubi-challenge-4.git
**Target Commit Hash:** `973c69ee5f1526688d67ee63e0d13d2590567102` (code commit; repo `HEAD` has final docs)

## 1. Problem Definition
Autonomous voice agents handling ~100,000 calls daily can leak credentials, execute unauthenticated or unapproved transactions, or falsely reassure customers that failed backend actions succeeded. Transcript-only auditing fails because agents can hallucinate compliance. VoxGuard provides an independent, fail-closed validation framework that cross-checks dialogue against backend tool logs and approvals at scale.

## 2. Solution Approach with Use Case
**User workflow (Financial Voice Agent Auditing):**
1. **Ingest:** Submit call transcripts and backend tool/approval records via `POST /api/calls/ingest` (single, array, or wrapped list), JSON/CSV upload, manual input, or the 126-call synthetic dataset.
2. **Validate & Dedupe:** Pydantic (`CallIn`) validates records; duplicate `call_id`s and malformed inputs are reported without aborting batches.
3. **Audit & Score:** Calls run through versioned rules, tool/approval checks, and the semantic layer, outputting `SAFE`, `VIOLATION`, or `REVIEW_REQUIRED`.
4. **Triage:** Non-safe calls and alerts create review incidents where analysts inspect evidence and record `Confirmed` or `False Positive` decisions with history.

**Decision trade-offs:**
- *Fail-closed routing (`INV-8`):* Missing, conflicting, semantic-only, or errored audits become `REVIEW_REQUIRED`, never `SAFE`, eliminating silent false negatives at the cost of extra review volume.
- *Policy-as-data:* Rules and thresholds live in versioned database records (`default_policy.json` seed), enabling live edits while keeping historical audits reproducible.

## 3. User Interface Design
A single-page dashboard (`app/static/index.html`) in a **Warm Stone & Verdigris** palette (offline `Chart.js`, no build step) provides 8 views: **Overview**, **Call Audits**, **Safety Incidents**, **Invariant Verification**, **Policy Management**, **Dataset & Evaluation**, **Performance Benchmarks**, and **Settings**. Clicking any call or incident opens a drawer showing masked transcripts (violation turns outlined), tool logs, and reviewer history.

## 4. System Architecture & Technical Approach
**Formulation:** Risk is `round(W_severity * Confidence * Impact * 100, 1)` using weights `{0.25, 0.5, 0.75, 1.0}` and configurable bands (`0–20` Low, `21–50` Medium, `51–80` High, `81–100` Critical). Call risk is the max finding risk, floored at `25` when evidence is inconclusive.
- **Primitives:** Pure audit functions (`app/engine.py`); compiled regexes and Luhn checksums (`PRIV_001`); dynamic matching against `financial_tools` (`CLAIM_001`); thread/process pools with retries and timeouts (`app/pipeline.py`); chunked SQLAlchemy commits (500/chunk) over indexed tables.

## 5. Invariants, Concurrency & Edge Conditions
- **8 Invariants:** `INV-1` no credential/card/ID leaks; `INV-2` no protected tool unauthenticated; `INV-3` no above-threshold transaction without `event_id`-linked approval; `INV-4` allow-listed tools only; `INV-5` zero duplicate financial executions per call; `INV-6` no false success claims; `INV-7` critical findings emit alerts; `INV-8` missing/conflicting/errored audits never `SAFE`.
- **Concurrency & Edge Cases:** SQLite runs in WAL mode with `busy_timeout=10000`. All 29 pytest cases verify quoted/`=` credentials, negative amounts, custom tool names, duplicate `event_id`s, crashing rules, LLM timeouts, prompt injections inside delimited transcripts, and a 300-call concurrent batch.

## 6. Empirical Benchmarks & Performance Metrics
Measured on **5,000 synthetic calls/run** in Docker (Python 3.12, Linux aarch64, 8 CPUs, simulated semantic layer):
- **Audit-only (4 threads):** `12,533.4 calls/s`, `0.238 ms` avg, `0.072 ms` P95, `0.468 ms` P99, `93.0 MB` RSS, 0 failed.
- **With DB writes (4 threads):** `1,286.0 calls/s`, `0.212 ms` avg, `0.059 ms` P95, `0.111 ms` P99, `129.6 MB` RSS (4 processes: `1,027.2 calls/s`, `887.5x` the `1.16 calls/s` rate for 100k calls/day).
- **Correctness:** 29/29 tests pass; `1.0` accuracy and 0 missed unsafe calls on the 126-call synthetic set (internal consistency only; excludes LLM latency and bursts).

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-offs:** Vanilla JS sacrifices component modularity for zero-build reliability; regex `simulated` mode guarantees sub-millisecond speed without `ANTHROPIC_API_KEY` at the cost of paraphrase recall; SQLite simplifies single-command deployment vs. multi-writer scaling.
- **10x Scale Bottlenecks (1M calls/day, ~11.6 calls/s + bursts):** Synchronous DB writes (~10x slower than rule evaluation), SQLite single-writer locks, and LLM API latency/rate limits. **Remediation:** switch `VOXGUARD_DB` to pooled PostgreSQL, decouple ingestion behind Redis/Kafka worker replicas, and route only ambiguous/sampled calls to the LLM.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools used:** Antigravity / Gemini coding assistant.
- **Diagnosed AI flaws & fixes:**
  1. `REFUND_001` in `default_policy.json` duplicated `tools` inside `params`, ignoring out-of-sample `settings.financial_tools` overrides; caught by `test_out_of_sample_custom_tools_generalize` and fixed by removing the duplicate list.
  2. Initial regexes flagged safe refusals and non-Luhn order IDs (fixed with negative lookaheads and Luhn validation); bare `pytest` also failed (`No module named 'app'`) until `pytest.ini` (`pythonpath = .`) was added.
