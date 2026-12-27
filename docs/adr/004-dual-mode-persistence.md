# ADR-004: Dual-Mode Persistence for Zero-Cost Reproducibility

## Status
Accepted

## Context
Reviewers and junior/mid engineers running portfolio repositories locally often lack paid cloud accounts, OpenAI API keys, GPUs, or a heavy local container cluster. Conversely, enterprise hiring managers expect production database choices (`SQL Server`, `PostgreSQL`, `MongoDB`).

## Decision
- **AuthService:** `SQL Server` (default `MSSQLLocalDB` on Windows / `SQL Server 2022` in Docker Compose), with `Sqlite` CI fallback.
- **DocumentService:** `PostgreSQL` in Docker Compose / `Sqlite` zero-install local dev mode.
- **AuditService:** `MongoDB` in Docker Compose / append-only `NDJSON` store in zero-install local dev mode.
- **RagEngine:** Zero-cost `GroundedExtractiveAnswerer` by default, with optional local `Ollama` (`LLM_PROVIDER=ollama`).

## Consequences
- Every hiring manager can run the entire platform via `docker compose up --build` (real SQL Server + PostgreSQL + MongoDB) **or** via `scripts/dev.ps1` with zero paid API keys.
