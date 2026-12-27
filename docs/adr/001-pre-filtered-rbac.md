# ADR-001: Pre-Filtered RBAC in Retrieval Rather Than Prompt Instructions

## Status
Accepted

## Context
Many enterprise RAG prototypes pass all top-k vector search chunks into the LLM prompt and instruct the model: *"Do not reveal information the user is not authorized to see."* Under adversarial prompts or indirect prompt injection, LLMs routinely leak restricted context present in their context window.

## Decision
1. `YarpApiGateway` strips all client-supplied `X-User-*`, `X-Ad-*`, and `X-Internal-*` headers and injects verified claims exclusively from the signed JWT.
2. `RagEngine` enforces `allowed_groups ∩ user_groups != ∅` and `status == "Active"` **before** BM25/vector scoring, RRF fusion, reranking, or answer synthesis.
3. Quarantined documents are never returned, even to `Admin`/`SecOps` roles during normal RAG querying.

## Consequences
- Zero-byte restricted context ever enters the answerer/LLM window, eliminating prompt-level RBAC leakage.
- Requires syncing AD/LDAP-like group claims accurately in `AuthService` and tagging documents on ingestion.
