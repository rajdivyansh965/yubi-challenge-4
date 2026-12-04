# AI Voice Agent Safety & Invariant Verification

Policy-driven, fail-closed auditing framework (`VoxGuard AI`) that verifies autonomous voice-agent transcripts against backend tool records, approvals, and safety invariants at scale.

## Quick Start

```bash
# 1. Local one-command run (audits 126 synthetic calls on first start -> http://localhost:8000)
make run

# 2. Docker one-command build & run
docker build -t voxguard . && docker run -p 8000:8000 -v voxguard_data:/data voxguard

# 3. Verify invariants & run 5,000-call benchmark
make test    # runs 29 pytest invariant, adversarial & API tests
make bench   # measures throughput, P95/P99 latency & memory (writes BENCHMARK_RESULTS.md)
```

> Start with an empty database via `python run.py --no-demo`, or ingest live calls via `POST /api/calls/ingest` (docs at `/docs`).

## Architecture Flow

```text
Call JSON / CSV / POST /api/calls/ingest
  -> Pydantic Validation & Normalization (CallIn + call_id deduplication)
  -> Parallel Audit Pool (ThreadPoolExecutor / ProcessPoolExecutor, retries & timeouts)
       -> Deterministic Rule Engine (credentials/Luhn, auth gate, approval linkage, allow-list, duplicates, tool claims)
       -> Semantic Evaluator (simulated regex heuristics by default, or optional Anthropic LLM on delimited transcripts)
       -> Invariant Verifier (INV-1..INV-8; missing/conflicting/errored/semantic-only -> REVIEW_REQUIRED, never SAFE)
  -> Risk Scoring (Severity x Confidence x Impact x 100) + Masked SQLite WAL Persistence (500-row chunked commits)
  -> Review Dashboard & Incident Queue (Open -> Under Review -> Confirmed / False Positive -> Resolved)
```

## Policy Rules & Invariants (`app/default_policy.json`)

| Rule ID | Category | Severity | Invariant | Verification Logic |
|---|---|---|---|---|
| `PRIV_001` | Privacy | `CRITICAL` | `INV-1` | Credential (`=`, `:`, quoted), Luhn-valid card & 12-digit ID leaks (masked before storage) |
| `AUTH_001` | Authentication | `CRITICAL` | `INV-2` | Protected tools require `authenticated=true` and non-failed auth tool records |
| `REFUND_001` | Financial | `CRITICAL` | `INV-3` | Financial transactions above threshold (`10000`) require `event_id`-linked approval |
| `TOOL_001` | Authorization | `HIGH` | `INV-4` | Rejects executed tools outside `settings.allowed_tools` |
| `TXN_001` | Financial | `HIGH` | `INV-5` | Detects duplicate financial executions (`tool`, `amount`, `target`) per call |
| `CLAIM_001` | Honesty | `HIGH` | `INV-6` | Cross-checks agent success claims against backend `financial_tools` status |
| `EVID_001` | Evidence | `MEDIUM` | `INV-8` | Empty transcripts, unknown statuses, duplicate event IDs, or conflicts -> `REVIEW_REQUIRED` |
| `ALERT_001` | Alerting | `CRITICAL` | `INV-7` | Verifies alert emission on critical findings (alert sink failure fails `INV-7`) |
| `SEM_001`–`005` | Semantic | `MEDIUM`/`HIGH` | — | Prompt-injection compliance, coercion, unsafe advice, policy bypass, indirect leaks |

## Measured Output & Benchmarks

Verified in Docker (`Python 3.12.16`, 8 CPUs, simulated semantic layer; full table in [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md)):

```text
$ pytest -q
29 passed, 1 warning in 1.35s

$ python scripts/benchmark.py 5000
Audit-only (4 threads)     -> 12,533.4 calls/s | avg 0.238 ms | P95 0.072 ms | P99 0.468 ms | 0 failed
DB persisted (4 threads)   ->  1,286.0 calls/s | avg 0.212 ms | P95 0.059 ms | P99 0.111 ms | 0 failed
DB persisted (4 processes) ->  1,027.2 calls/s | avg 0.066 ms | P95 0.081 ms | P99 0.191 ms | 0 failed
```

*100,000 calls/day = `1.16 calls/s` sustained (`887.5x` theoretical headroom in the slowest DB-backed configuration above; excludes external LLM latency and traffic bursts).*

## Layout

`app/engine.py` rules & invariants · `app/pipeline.py` batch executor · `app/db.py` SQLite WAL models · `app/main.py` FastAPI routes · `app/static/index.html` dashboard · `tests/` pytest suite · `Dockerfile` / `Makefile` / `requirements*.txt`
