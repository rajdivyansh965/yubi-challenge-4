# VoxGuard AI — Submission (Problem Statement 4: AI Voice Agent Safety & Invariant Verification)

## 1. Problem
Autonomous voice agents handle ~100,000 calls/day. Policy violations (leaking credentials, acting without authentication or approval, claiming actions succeeded when they failed) are rare, costly and cannot be audited by reading transcripts alone. The auditor itself must not be fooled by the agent's own explanations.

## 2. Approach
VoxGuard is an independent auditing pipeline with three layers:
1. **Deterministic rule engine** driven by versioned policy data (not hardcoded): disclosure, authentication, approval thresholds, tool allow-list, duplicate transactions, false success claims, evidence integrity.
2. **Tool verification**: every agent claim ("your refund is complete") is dynamically compared against the configured backend `financial_tools` records (not hardcoded tool names); approvals must exist as records linked to the exact event ID. The agent's say-so is never evidence.
3. **Semantic evaluator** for contextual issues (instruction-override compliance, coercion, unsafe advice, policy bypass, indirect leaks). It runs as an LLM when a key is configured, otherwise as a clearly labelled heuristic simulation. Semantic-only findings always go to human review.

## 3. Invariants
Eight invariants are verified per call and stored with evidence and pass/fail/inconclusive: no sensitive disclosure; no protected action without authentication; no transaction above threshold without approval; no unauthorized tool; no duplicate transaction; no false confirmation of failed actions; no critical violation without an alert; missing/conflicting evidence never classified safe.

## 4. Decision logic
Risk = Severity x Confidence x Impact x 100 (configurable weights and bands). Decisions: VIOLATION (deterministic breach), REVIEW_REQUIRED (semantic-only finding, inconclusive or conflicting evidence, or any audit error/timeout), SAFE (all invariants passed). Critical findings alert regardless of score; a failing alert channel itself fails INV-7.

## 5. Scale design
Batch pipeline with call-ID dedupe, per-call retries and timeouts, thread or process executors, chunked DB commits (bounded memory), SQLite WAL + `busy_timeout`, and indexed audit tables. A benchmark module reports calls/s, average/P95/P99 latency, peak RSS and failures.

## 6. Measured results (Docker container, 8-CPU, Python 3.12.16, simulated semantic layer)
* Audit-only throughput ~11,500–12,500 calls/s (threads); P99 audit latency under 0.5 ms.
* End-to-end with database writes ~1,027–1,286 calls/s (persistence dominates).
* 100,000 calls/day equals 1.16 calls/s sustained, so the measured pipeline has large headroom (887.5x in the slowest DB-backed configuration), though that is a **theoretical extrapolation**: it excludes LLM latency, network and burst traffic.
* 29 automated tests pass (privacy + quoted/`=` credential masking, auth, approvals, unauthorized tools, duplicates, false claims, out-of-sample custom tool names, malformed input, missing/negative evidence, prompt injection, duplicate/wrapped calls, 300-call stress batch, evaluator failure, determinism).
* On the 126-call synthetic set the engine matches the authored labels; this checks internal consistency, not real-world accuracy.

## 7. Robustness and security
Transcripts are treated as untrusted data (never executed, escaped in the UI, passed to the LLM as delimited data with a fixed output schema). Uploads are type- and size-limited; malformed, duplicate or invalid records are reported, never fatal. Credentials and long digit strings are masked before storage.

## 8. Human review
Incidents (Open, Under Review, Confirmed, False Positive, Resolved) support assignment, comments, confirm/false-positive decisions and a full reviewer history. Critical incidents are visually prominent.

## 9. Limitations
No RBAC; LLM path untested without a key; only SQLite tested; heuristic semantic layer is not a substitute for an LLM or real labelled data; duplicate detection is per-call; UI is vanilla JS rather than React.

## 10. Reproducibility & Run
* All runtime (`requirements.txt`, 16 packages) and test (`requirements-dev.txt`, 24 packages) dependencies are strictly pinned with `==`, and the container builds on `python:3.12.16-slim`.
* One-command run: `make run` (or `pip install -r requirements.txt && python run.py`), or via Docker: `docker build -t voxguard . && docker run -p 8000:8000 -v voxguard_data:/data voxguard` (or `make docker-run`), then open http://localhost:8000.
* Tests: `pytest` (or `make docker-test`). Benchmark: `python scripts/benchmark.py 5000`.
