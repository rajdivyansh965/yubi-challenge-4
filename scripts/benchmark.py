"""Measured benchmark. Usage: python scripts/benchmark.py [N_CALLS]   -> prints a table and writes BENCHMARK_RESULTS.md"""
import os, platform, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.bench import estimate_for_daily, run_benchmark

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    rows = []
    for executor, workers, persist in [("thread", 1, False), ("thread", 4, False), ("process", 4, False), ("thread", 4, True), ("process", 4, True)]:
        r = run_benchmark(n, executor, workers, persist)
        rows.append(r)
        print(r, flush=True)
    best = max(r["throughput"] for r in rows)
    lines = [f"# Measured benchmark ({n} synthetic calls per run)", "",
             f"Machine: {platform.platform()}, {os.cpu_count()} logical CPUs, Python {platform.python_version()}. Semantic layer: simulated (regex heuristics, no LLM latency).", "",
             "| executor | workers | DB writes | calls/s | avg ms | P95 ms | P99 ms | peak RSS MB* | failed |", "|---|---|---|---|---|---|---|---|---|"]
    lines += [f"| {r['executor']} | {r['workers']} | {'yes' if r['persisted'] else 'no'} | {r['throughput']} | {r['avg_ms']} | {r['p95_ms']} | {r['p99_ms']} | {r['peak_rss_mb']} | {r['failed']} |" for r in rows]
    slow = min(r["throughput"] for r in rows if r["persisted"])
    e = estimate_for_daily(slow)
    lines += ["", "*Peak RSS is cumulative for this Python process (it never decreases between runs).", "",
              f"**Theoretical (NOT measured):** 100,000 calls/day = {e['required_sustained_calls_per_s']} calls/s sustained; the slowest end-to-end configuration above (with DB writes) is {e['headroom_x']}x that. {e['label']}."]
    open(os.path.join(os.path.dirname(__file__), "..", "BENCHMARK_RESULTS.md"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
