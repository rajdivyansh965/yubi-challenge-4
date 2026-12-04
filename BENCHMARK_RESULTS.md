# Measured benchmark (5000 synthetic calls per run)

Machine: Linux-7.0.14-linuxkit-aarch64-with-glibc2.41, 8 logical CPUs, Python 3.12.16 (Docker container). Semantic layer: simulated (regex heuristics, no LLM latency).

| executor | workers | DB writes | calls/s | avg ms | P95 ms | P99 ms | peak RSS MB* | failed |
|---|---|---|---|---|---|---|---|---|
| thread | 1 | no | 11518.8 | 0.065 | 0.075 | 0.194 | 92.6 | 0 |
| thread | 4 | no | 12533.4 | 0.238 | 0.072 | 0.468 | 93.0 | 0 |
| process | 4 | no | 5911.3 | 0.07 | 0.098 | 0.227 | 106.9 | 0 |
| thread | 4 | yes | 1286.0 | 0.212 | 0.059 | 0.111 | 129.6 | 0 |
| process | 4 | yes | 1027.2 | 0.066 | 0.081 | 0.191 | 143.2 | 0 |

*Peak RSS is cumulative for this Python process (it never decreases between runs).

**Theoretical (NOT measured):** 100,000 calls/day = 1.16 calls/s sustained; the slowest end-to-end configuration above (with DB writes) is 887.5x that. THEORETICAL extrapolation from the measured number; ignores LLM latency, network, DB contention and peak-hour bursts.
