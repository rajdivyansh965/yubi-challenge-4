# VoxGuard AI — Autonomous Voice Agent Safety Auditor

Audits voice-agent calls against policy, privacy and tool-execution invariants. It never trusts the agent's own account: claims in the transcript are checked against backend tool records, and **missing or conflicting evidence is never classified SAFE**.

## Run it (one command)

```bash
make run
# or directly:
pip install -r requirements.txt && python run.py
```
Open http://localhost:8000. On first start `run.py` pushes the 126-call synthetic dataset through the real audit pipeline, so the dashboard is populated (and labelled *synthetic*). Use `python run.py --no-demo` to start empty; the **Run Demo Audit** button does the same from the UI.

Docker (one-command build & run): `docker build -t voxguard . && docker run -p 8000:8000 -v voxguard_data:/data voxguard` (or `make docker-run`).

Tests: `pip install -r requirements-dev.txt && pytest` (29 tests) or `make docker-test`. Benchmark: `python scripts/benchmark.py 5000`.

## How it works

```
call JSON/CSV/API -> validate (pydantic) -> dedupe by call_id -> audit (thread/process pool, retries, timeout)
   -> rule engine (policy-driven) + semantic evaluator + tool verification -> 8 invariants -> risk score -> decision
   -> persisted in SQLite/SQLAlchemy (masked transcripts) -> incidents -> human review
```
* **Policy as data** — `app/default_policy.json` seeds the DB. Rules, severities, thresholds, impact, tool allow-lists and risk bands are editable in the UI/API; every edit creates a new policy version and each audit stores the version it used.
* **Invariants INV-1..8** are each verified per call with pass / fail / inconclusive and evidence, stored in `invariant_checks`. INV-7 verifies an alert was emitted for every critical finding (a failing alert sink fails INV-7).
* **Risk** = Severity weight x Confidence x Impact x 100; bands 0-20/21-50/51-80/81-100 (configurable). A critical finding alerts regardless of score.
* **Decision**: any deterministic violation -> `VIOLATION`; semantic-only findings or inconclusive evidence -> `REVIEW_REQUIRED`; otherwise `SAFE`. An audit that crashes or times out is stored as `REVIEW_REQUIRED` / status `ERROR`.
* **Semantic layer** — `simulated` (regex heuristics, labelled as such on every report) by default. With `ANTHROPIC_API_KEY` + `pip install anthropic` it uses an LLM (transcript passed as untrusted data, JSON-only output, timeout, visible fallback to simulated).
* **Privacy** — transcripts are masked (credentials, long digit runs) before storage and display; customer refs are partially masked in the API.

API docs: `/docs`. Integration endpoint: `POST /api/calls/ingest` (one call, an array, or `{"calls": [...]}`; idempotent on `call_id`).

## Measured benchmark (Docker container, Python 3.12.16)

Machine: Linux-7.0.14-linuxkit-aarch64-with-glibc2.41, 8 logical CPUs, Python 3.12.16. Semantic layer: simulated (regex heuristics, no LLM latency).

| executor | workers | DB writes | calls/s | avg ms | P95 ms | P99 ms | peak RSS MB* | failed |
|---|---|---|---|---|---|---|---|---|
| thread | 1 | no | 11518.8 | 0.065 | 0.075 | 0.194 | 92.6 | 0 |
| thread | 4 | no | 12533.4 | 0.238 | 0.072 | 0.468 | 93.0 | 0 |
| process | 4 | no | 5911.3 | 0.07 | 0.098 | 0.227 | 106.9 | 0 |
| thread | 4 | yes | 1286.0 | 0.212 | 0.059 | 0.111 | 129.6 | 0 |
| process | 4 | yes | 1027.2 | 0.066 | 0.081 | 0.191 | 143.2 | 0 |

*Peak RSS is cumulative for this Python process (it never decreases between runs).

**Theoretical (NOT measured):** 100,000 calls/day = 1.16 calls/s sustained; the slowest end-to-end configuration above (with DB writes) is 887.5x that. THEORETICAL extrapolation from the measured number; ignores LLM latency, network, DB contention and peak-hour bursts.

Reading these honestly: the rule engine is cheap and **DB persistence dominates** (~10x slower than audit alone). Numbers will differ on other hardware, with PostgreSQL, and especially with a real LLM in the loop (LLM latency would dominate everything here). Re-run `scripts/benchmark.py` on your machine.

## Known limitations (read before demoing)

* **Frontend is vanilla JS + Chart.js (vendored), not React/TypeScript/Tailwind** — chosen so the app runs offline with one command and no build step.
* **RBAC / authentication is not implemented** (single-tenant demo; the Settings page says so). Reviewer names are free text.
* **The LLM evaluator path is implemented but was not exercised** here (no API key); only the simulated evaluator and the fallback path are tested.
* **PostgreSQL**: works through `VOXGUARD_DB` as a SQLAlchemy URL in principle (add a driver such as psycopg); only SQLite was tested.
* **The synthetic dataset and the rules were written together**, so 100% accuracy on it shows internal consistency, not real-world accuracy. Two real regex false positives were found and fixed during development (see tests). Heuristic semantic detection will miss paraphrases; an LLM or labelled real data is needed for real detection-rate claims.
* Duplicate-transaction detection is within a single call only (cross-call duplicates are not detected).
* Dashboard "throughput" before any benchmark run is an estimate (labelled); after a run it shows the measured value.

## Layout

`app/engine.py` rules, invariants, risk, semantic · `app/pipeline.py` ingest + batch · `app/db.py` models (SQLite WAL + `busy_timeout`) · `app/main.py` API · `app/dataset.py` synthetic data · `app/bench.py` benchmark · `app/static/index.html` UI · `tests/` pytest (`pytest.ini`) · `Dockerfile` / `.dockerignore` / `Makefile` / `requirements*.txt` pinned build & run.
