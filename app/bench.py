"""Measured benchmark. Throughput = end-to-end (validate + audit [+ persist]); latency = per-call audit time."""
from __future__ import annotations
import resource, statistics, sys, time
from . import db
from .dataset import generate
from .pipeline import process_batch


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else 0.0


def run_benchmark(n=2000, executor="thread", workers=4, persist_results=False, session_factory=None):
    sf = session_factory or db.make_session_factory("sqlite:///:memory:")
    s = sf()
    db.seed_policy_if_empty(s)
    calls = generate(n, seed=99, prefix="BENCH", labelled=False)
    t0 = time.perf_counter()
    res = process_batch(s, calls, source="benchmark", executor=executor, workers=workers, persist_results=persist_results)
    wall = time.perf_counter() - t0
    lat = res["latencies_ms"]
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 if sys.platform != "darwin" else 1024 * 1024)
    out = dict(executor=executor, workers=workers, n_calls=res["audited"], persisted=persist_results, wall_s=round(wall, 3),
               throughput=round(res["audited"] / wall, 1) if wall else 0, avg_ms=round(statistics.mean(lat), 3) if lat else 0,
               p95_ms=round(pct(lat, 95), 3), p99_ms=round(pct(lat, 99), 3), peak_rss_mb=round(rss, 1), failed=res["failed"] + len(res["invalid"]))
    s.close()
    return out


def estimate_for_daily(throughput, daily=100_000):
    need = daily / 86400
    return {"required_sustained_calls_per_s": round(need, 2), "headroom_x": round(throughput / need, 1) if throughput else 0,
            "label": "THEORETICAL extrapolation from the measured number; ignores LLM latency, network, DB contention and peak-hour bursts"}
