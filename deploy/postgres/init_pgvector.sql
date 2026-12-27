-- Production PostgreSQL + pgvector schema for MizanGuard Hybrid RAG
-- Demonstrates HNSW cosine vector search + GIN full-text search + RRF fusion
-- with STRICT pre-filtered AD/RBAC groups and Active-only lifecycle status.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS document_chunks (
    chunk_id             TEXT PRIMARY KEY,
    doc_id               TEXT NOT NULL,
    doc_title            TEXT NOT NULL,
    page_number          INT  NOT NULL,
    clause_ref           TEXT NOT NULL,
    body_text            TEXT NOT NULL,
    normalized_text      TEXT NOT NULL,
    allowed_groups       TEXT[] NOT NULL DEFAULT ARRAY['AllEmployees'],
    status               TEXT NOT NULL CHECK (status IN ('Active', 'Deprecated', 'Quarantined')),
    superseded_by_doc_id TEXT NULL,
    effective_from       TEXT NOT NULL DEFAULT '',
    embedding            vector(1024) NOT NULL,
    search_tsv           tsvector GENERATED ALWAYS AS (to_tsvector('simple', normalized_text)) STORED,
    created_at_utc       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Fast pre-filtered RBAC & lifecycle lookups
CREATE INDEX IF NOT EXISTS idx_chunks_allowed_groups ON document_chunks USING GIN (allowed_groups);
CREATE INDEX IF NOT EXISTS idx_chunks_status ON document_chunks (status);

-- Dense HNSW vector index & sparse lexical GIN index
CREATE INDEX IF NOT EXISTS idx_chunks_embedding_hnsw
    ON document_chunks USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

CREATE INDEX IF NOT EXISTS idx_chunks_search_tsv
    ON document_chunks USING GIN (search_tsv);

-- Reference Hybrid RRF Query (strict RBAC + Active pre-filter inside CTEs):
-- Parameters: $1 = query embedding vector(1024), $2 = normalized query text,
--             $3 = user AD groups TEXT[], $4 = top_k INT
/*
WITH authorized AS (
    SELECT *
    FROM document_chunks
    WHERE status = 'Active'
      AND allowed_groups && $3::text[]
),
dense AS (
    SELECT chunk_id, ROW_NUMBER() OVER (ORDER BY embedding <=> $1) AS rnk
    FROM authorized
    ORDER BY embedding <=> $1
    LIMIT 30
),
sparse AS (
    SELECT chunk_id, ROW_NUMBER() OVER (ORDER BY ts_rank_cd(search_tsv, plainto_tsquery('simple', $2)) DESC) AS rnk
    FROM authorized
    WHERE search_tsv @@ plainto_tsquery('simple', $2)
    LIMIT 30
),
fused AS (
    SELECT
        COALESCE(d.chunk_id, s.chunk_id) AS chunk_id,
        COALESCE(1.0 / (60.0 + d.rnk), 0.0) + COALESCE(1.0 / (60.0 + s.rnk), 0.0) AS rrf_score
    FROM dense d
    FULL OUTER JOIN sparse s ON d.chunk_id = s.chunk_id
)
SELECT c.chunk_id, c.doc_id, c.doc_title, c.page_number, c.clause_ref, c.body_text, f.rrf_score
FROM fused f
JOIN authorized c ON c.chunk_id = f.chunk_id
ORDER BY f.rrf_score DESC
LIMIT $4;
*/
