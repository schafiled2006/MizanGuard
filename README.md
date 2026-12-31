# MizanGuard — Zero-Leak Enterprise Persian AI & Document Governance Platform

> **میزان‌گارد:** گیت‌وی امنیتی LLM و موتور RAG سازمانی فارسی با کنترل دسترسی در سطح سند (Pre-Filtered RBAC)، کشف نفوذ غیرمستقیم در PDF، سانسور PII بومی ایران با Checksum واقعی، نسخه‌بندی بخشنامه‌ها و ۲ بنچمارک قابل‌تکرار — قابل اجرا با **هزینه صفر دلار (`$0`)** و بدون نیاز به API Key پولی.

[![MizanGuard CI](https://github.com/schafiled2006/MizanGuard/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/schafiled2006/MizanGuard/actions/workflows/ci.yml)
![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4)
![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB)
![YARP](https://img.shields.io/badge/Gateway-YARP-0078D4)
![License](https://img.shields.io/badge/Cost-%240%20Local--First-10B981)

---

## Why MizanGuard Exists

Iranian banks, fintechs, holdings, universities, and enterprises hit five concrete blockers when deploying internal LLM assistants:

1. **Data Sovereignty & Cost:** Confidential documents cannot leave internal networks for paid foreign cloud APIs.
2. **RAG Access-Control Leakage:** Naive vector search ignores AD/RBAC groups and leaks restricted HR, finance, or executive chunks into lower-privilege answers.
3. **Persian Text & Circular Drift:** Arabic variants (`ك`/`ي`), ZWNJ (نیم‌فاصله), digit scripts (`۰-۹`/`٠-٩`), tables, and superseded circulars (`۱۴۰۱` → `۱۴۰۴`) cause missed citations or outdated policy answers.
4. **Direct & Indirect Prompt Injection:** Persian, Finglish, ZWNJ/BiDi stealth characters, Base64 payloads, and hidden instructions embedded inside uploaded vendor PDFs.
5. **Iranian PII Leakage:** Naive regex masks random tracking numbers while missing Persian-digit National IDs, Sheba IBANs, and card numbers.

### Honest Positioning vs. Existing Open-Source Tools
- `jmfloreszazo/yarp_aigateway` covers generic English YARP gateway proxying.
- `sadrmanesh/persian-rag` is a Python NLP retrieval toolkit.
- **MizanGuard** unifies both concerns inside an enterprise **`.NET 8` microservices platform** with **checksum-validated Iranian PII masking (`Mod-11`, `ISO 7064 Mod-97`, `Luhn`)**, **indirect PDF injection quarantine**, **pre-filtered AD/RBAC retrieval**, **circular lifecycle/supersession versioning**, **immutable audit trails**, **OpenTelemetry tracing**, and **two reproducible ablation benchmarks**.

---

## Architecture

```mermaid
flowchart LR
    UI["RTL Control Center\n(HTML5 / CSS3 / Vanilla JS)"] --> GW["YarpApiGateway (:5000)\n.NET 8 | Rate Limit | JWT | Header Anti-Spoofing"]
    GW -->|"/api/auth/*"| AUTH["AuthService (:5101)\nClean Arch + CQRS/MediatR\nSQL Server (LocalDB / Docker)"]
    GW -->|"/api/docs/*"| DOCS["DocumentService (:5102)\nClean Arch + CQRS/MediatR\nPostgreSQL / SQLite"]
    GW -->|"/api/audit/*"| AUDIT["AuditService (:5103)\nImmutable Event Log\nMongoDB / NDJSON"]
    GW -->|"/api/rag/*"| RAG["RagEngine (:5200)\nPython FastAPI\nPersian Hybrid RAG + Guardrails"]
    DOCS -->|"POST /internal/ingest"| RAG
    AUTH -->|"POST /internal/audit"| AUDIT
    RAG -->|"POST /internal/audit"| AUDIT
    RAG --> ANS["Answerer Abstraction\n1) Grounded Extractive ($0 Default)\n2) Ollama Local LLM (Optional)"]
```

---

## Reproducible Benchmarks (Real Measured Output)

### 1. Persian RAG Evaluation (`python eval/run_rag_eval.py`)
40 handcrafted Persian queries across 8 enterprise circulars (Arabic variants, ZWNJ omissions, Markdown tables, RBAC-scoped docs, and superseded-circular traps). See [rag-results.md](docs/benchmarks/rag-results.md).

| Pipeline Stage | Recall@5 | MRR | Top-1 Page Citation Acc | Superseded Leak Rate | Grounded Faithfulness |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. Fixed Chunks + Raw Vector (No Version Filter) | 100.0% | 0.963 | 72.5% | 33.3% | 90.8% |
| 2. Clause Chunks + Raw Vector (No Version Filter) | 100.0% | 0.988 | 92.5% | 33.3% | 92.9% |
| 3. Clause + Persian Norm + Hybrid RRF | 100.0% | 0.963 | 92.5% | 66.7% | 100.0% |
| **4. Full MizanGuard (Hybrid + Rerank + Active-Only)** | **100.0%** | **1.000** | **100.0%** | **0.0%** | **93.3%** |

> **Key engineering insight:** Improving hybrid retrieval *without* lifecycle filtering actually raised obsolete-circular leakage from `33.3%` to `66.7%` (because `۱۴۰۱` matched the deprecated doc more strongly). Pairing hybrid reranking with `Active`-only pre-filtering reduced leaks to **0.0%**.

### 2. Prompt Injection & Iranian PII Benchmark (`python eval/run_guardrail_eval.py`)
60 labeled prompts (English, Persian, Finglish, ZWNJ/BiDi stealth bypasses, Base64, semantic paraphrases, benign lookalikes, valid Iranian PII, and invalid tracking numbers). See [guardrail-results.md](docs/benchmarks/guardrail-results.md).

| Guardrail Layer | Attack Block Recall | Blocked / Total | Benign FPR | p50 Latency | p95 Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 1. Baseline English Regex Only | 10.0% | 3/30 | 0.0% | 0.005 ms | 0.008 ms |
| 2. + Anti-Bypass Normalizer + Base64 + FA/Finglish | 70.0% | 21/30 | 0.0% | 0.032 ms | 0.051 ms |
| **3. Full MizanGuard (+ Semantic N-gram Classifier)** | **83.3%** | **25/30** | **0.0%** | **0.366 ms** | **0.493 ms** |

| PII Detector | Precision | Recall | False Positives (Fake Numbers) | Missed Valid PII |
| :--- | :---: | :---: | :---: | :---: |
| Naive Digit Regex (No Checksum) | 53.8% | 77.8% | 6 | 2 |
| **MizanGuard Checksum PII (`Mod-11` / `Mod-97` / `Luhn`)** | **100.0%** | **100.0%** | **0** | **0** |

> *Honesty note:* 5/30 heavily paraphrased semantic attacks evade the lightweight local n-gram classifier (`0.49 ms` p95). In GPU production deployments, Layer 3 swaps directly to a fine-tuned transformer (`ParsBERT` / `DeBERTa` prompt-guard) behind the same interface.

### 3. Live Concurrent Load Benchmark (`python eval/run_load_bench.py` / `k6 run eval/loadtest.js`)
200 requests per scenario × 20 concurrent workers **live through `YarpApiGateway`**, zero mocking. See [load-results.md](docs/benchmarks/load-results.md).

| Scenario | Stage | Throughput | p50 Latency | p95 Latency | Unexpected Errors |
| :--- | :--- | :---: | :---: | :---: | :---: |
| End-to-End Hybrid RAG Query | Before (sync audit) | 2.4 req/s | 8,259.4 ms | 11,369.7 ms | 38 |
| **End-to-End Hybrid RAG Query** | **After (pooled bg audit)** | **59.4 req/s** | **320.6 ms** | **422.2 ms** | **0** |
| Edge Guardrail Block (`403`) | Before (sync audit) | 3.2 req/s | 4,422.3 ms | 11,068.7 ms | 16 |
| **Edge Guardrail Block (`403`)** | **After (pooled bg audit)** | **125.1 req/s** | **154.4 ms** | **196.1 ms** | **0** |

### Additional Enterprise Artifacts
- **Production `PostgreSQL + pgvector` SQL:** [`deploy/postgres/init_pgvector.sql`](deploy/postgres/init_pgvector.sql) (HNSW vector index + GIN full-text index + strict pre-filtered RBAC RRF CTE query)
- **Real PDF Upload & Quarantine Samples:** [`eval/datasets/pdf_samples/`](eval/datasets/pdf_samples/) (`clean_vpn_policy.pdf` → `Active`, `poisoned_vendor_offer.pdf` → `Quarantined`)
- **Role-Gated Document Governance:** `POST /api/docs`, `POST /api/docs/upload-pdf`, and `POST /api/docs/{id}/deprecate` enforce `Admin`/`SecOps`/`HRSpecialist`/`FinanceManager` (`403` for `Employee`/`Intern`)
- **Production Secret Fail-Fast:** `AuthService` and `YarpApiGateway` refuse to start in `Production` with the default dev JWT key unless `MIZANGUARD_DEMO_MODE=true`
- **Live Security Headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`

---

## 60-Second Quick Start

### Option A: Zero-Docker Local Run on Windows (Uses Installed .NET 8 + LocalDB + Python 3.11)
```powershell
.\scripts\dev.ps1
# Optional: enable local Ollama LLM
.\scripts\dev.ps1 -UseOllama
```
Open **`http://localhost:5000`**.

### Option B: Full Containerized Stack (SQL Server 2022 + PostgreSQL 16 + MongoDB 7)
```bash
docker compose up --build
```
Optional on-prem LLM profile:
```bash
docker compose --profile ollama up --build
```

### Seeded Demo Accounts (Dev/Demo Only)
| Role | Email | Password | AD-Like Groups |
| :--- | :--- | :--- | :--- |
| کارآموز | `intern@mizanguard.local` | `Demo@12345` | `AllEmployees` |
| کارشناس منابع انسانی | `hr@mizanguard.local` | `Demo@12345` | `AllEmployees`, `HR` |
| مدیر مالی و اجرایی | `finance@mizanguard.local` | `Demo@12345` | `AllEmployees`, `Finance`, `Executive` |
| ادمین امنیت (SecOps) | `admin@mizanguard.local` | `Admin@12345` | All groups |

### API Documentation (Swagger / OpenAPI)
Each .NET service serves Swagger UI at `/swagger` and its OpenAPI document at `/swagger/v1/swagger.json` (host ports below are the Docker Compose mappings):

| Service | Swagger UI |
| :--- | :--- |
| AuthService | `http://localhost:5101/swagger` |
| DocumentService | `http://localhost:5102/swagger` |
| AuditService | `http://localhost:5103/swagger` |

Service-to-service endpoints under `/internal/*` are intentionally excluded from the published documents. In AuthService, log in via `POST /api/auth/login` and paste the returned access token into Swagger UI's **Authorize** dialog to call protected endpoints.

---

## Running Tests & Benchmarks

```powershell
# Python RagEngine tests (23 tests)
.\.venv\Scripts\python.exe -m pytest src/RagEngine/tests -v

# .NET 8 unit & gateway integration tests
dotnet test MizanGuard.sln

# Regenerate reproducible benchmark tables
.\.venv\Scripts\python.exe eval/run_rag_eval.py
.\.venv\Scripts\python.exe eval/run_guardrail_eval.py
```

---

## Architecture Decision Records (`docs/adr/`)
- [ADR-001: Pre-Filtered RBAC in Retrieval Rather Than Prompt Instructions](docs/adr/001-pre-filtered-rbac.md)
- [ADR-002: SHA-256 Refresh Token Rotation with Token-Family Reuse Detection](docs/adr/002-refresh-token-rotation-reuse.md)
- [ADR-003: Hybrid Persian Retrieval with Active-Version Filter](docs/adr/003-hybrid-persian-retrieval.md)
- [ADR-004: Dual-Mode Persistence for Zero-Cost Reproducibility](docs/adr/004-dual-mode-persistence.md)

---

## Author
**Mikaeil Dehghani** — Backend Developer (.NET) | Infrastructure & AI Engineering  
[GitHub](https://github.com/schafiled2006) • [LinkedIn](https://linkedin.com/in/mikaeil-dehghani-b76600395)
