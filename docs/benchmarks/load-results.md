# MizanGuard — Live Concurrent Load Benchmark (Through YARP Gateway)

Measured against the live local 5-service stack (`http://127.0.0.1:5000`, **200** requests per scenario, **20** concurrent workers, zero mocking).

Reproduce: `python eval/run_load_bench.py` (or `k6 run eval/loadtest.js`)

## Before vs. After Real Bottleneck Diagnosis

The initial load test exposed a real concurrency bottleneck (`2.4 req/s`, `p95 = 11.4s`, `38` errors) caused by awaiting per-request `httpx.AsyncClient` audit writes directly on the FastAPI event loop and missing HTTP keep-alive pooling. Switching to a lifespan-scoped pooled async client, non-blocking background audit dispatch (`asyncio.create_task`), and HTTP keep-alive pooling yielded a **24×–39× throughput jump with zero errors**:

| Scenario | Stage | Requests | Throughput | p50 Latency | p95 Latency | p99 Latency | Unexpected Errors |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| End-to-End Hybrid RAG Query | Before (sync audit) | 200 | 2.4 req/s | 8,259.4 ms | 11,369.7 ms | 12,337.9 ms | 38 |
| **End-to-End Hybrid RAG Query** | **After (pooled bg audit)** | **200** | **59.4 req/s** | **320.6 ms** | **422.2 ms** | **1,090.3 ms** | **0** |
| Edge Guardrail Block (`403`) | Before (sync audit) | 200 | 3.2 req/s | 4,422.3 ms | 11,068.7 ms | 11,452.2 ms | 16 |
| **Edge Guardrail Block (`403`)** | **After (pooled bg audit)** | **200** | **125.1 req/s** | **154.4 ms** | **196.1 ms** | **210.9 ms** | **0** |
