# ADR-002: SHA-256 Refresh Token Rotation with Token-Family Reuse Detection

## Status
Accepted

## Context
Storing plaintext refresh tokens in a database or allowing indefinite reuse creates severe blast radius when a database backup or client token leaks.

## Decision
1. Refresh tokens are generated from 48 cryptographically random bytes and persisted **strictly as SHA-256 hex digests**.
2. Every login creates a unique `TokenFamilyId`. Rotating a refresh token marks the old token `Revoked` with `ReplacedByTokenHash` and issues a new token inside the same family.
3. Presenting an already-revoked token triggers **reuse detection**: every active token in the same `TokenFamilyId` is immediately revoked and a `TokenReuseDetected` audit event is emitted.

## Consequences
- Stolen refresh tokens cannot be silently replayed without invalidating the compromised session chain.
- Adds one extra database lookup/update per token refresh, negligible for enterprise session lifetimes.
