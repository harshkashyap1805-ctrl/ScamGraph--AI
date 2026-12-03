-- ============================================================
-- V1__init_schema.sql
-- ScamGraph AI — initial database schema
-- ============================================================

-- ── users ────────────────────────────────────────────────────
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    email         VARCHAR(255) NOT NULL UNIQUE,
    name          VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(20)  NOT NULL DEFAULT 'USER',
    enabled       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT users_role_chk CHECK (role IN ('USER','ADMIN'))
);

-- ── reports ──────────────────────────────────────────────────
-- A community-submitted fraud report (SMS, WhatsApp, banking site, etc.)
CREATE TABLE reports (
    id              BIGSERIAL    PRIMARY KEY,
    title           VARCHAR(500) NOT NULL,
    description     TEXT,
    raw_text        TEXT,
    reporter_phone  VARCHAR(30),          -- stored masked: +91-98XXX-XX123
    content_hash    VARCHAR(64)  NOT NULL, -- SHA-256 for duplicate detection
    risk_score      INTEGER      NOT NULL DEFAULT 0,
    risk_band       VARCHAR(20)  NOT NULL DEFAULT 'LOW',
    label           VARCHAR(20)  NOT NULL DEFAULT 'UNKNOWN',
    cluster_id      BIGINT,               -- FK set after cluster computation
    submitted_by    BIGINT       REFERENCES users(id) ON DELETE SET NULL,
    created_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT reports_band_chk  CHECK (risk_band IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    CONSTRAINT reports_label_chk CHECK (label IN ('SCAM','LEGITIMATE','UNKNOWN'))
);

-- ── indicators ───────────────────────────────────────────────
-- Graph nodes: a unique observable (URL, domain, phone, UPI ID, IP)
CREATE TABLE indicators (
    id           BIGSERIAL    PRIMARY KEY,
    type         VARCHAR(20)  NOT NULL,
    value        VARCHAR(1000) NOT NULL,
    report_count INTEGER      NOT NULL DEFAULT 0,
    first_seen   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT indicators_uq   UNIQUE (type, value),
    CONSTRAINT indicators_type_chk CHECK (type IN ('URL','DOMAIN','PHONE','UPI_ID','IP'))
);

-- ── report_indicators ────────────────────────────────────────
-- Many-to-many: which indicators appeared in which report
CREATE TABLE report_indicators (
    report_id    BIGINT NOT NULL REFERENCES reports(id)    ON DELETE CASCADE,
    indicator_id BIGINT NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    PRIMARY KEY (report_id, indicator_id)
);

-- ── indicator_edges ──────────────────────────────────────────
-- Graph edges: two indicators co-appeared in ≥1 report
CREATE TABLE indicator_edges (
    id         BIGSERIAL PRIMARY KEY,
    source_id  BIGINT    NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    target_id  BIGINT    NOT NULL REFERENCES indicators(id) ON DELETE CASCADE,
    weight     INTEGER   NOT NULL DEFAULT 1,  -- co-occurrence count
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT edges_uq     UNIQUE (source_id, target_id),
    CONSTRAINT edges_no_self CHECK (source_id <> target_id)
);

-- ── scan_results ─────────────────────────────────────────────
-- Individual analysis results (message or URL scan, not necessarily a report)
CREATE TABLE scan_results (
    id           BIGSERIAL    PRIMARY KEY,
    scan_type    VARCHAR(20)  NOT NULL,         -- 'MESSAGE' | 'URL'
    input_text   TEXT         NOT NULL,
    label        VARCHAR(20)  NOT NULL,
    confidence   DOUBLE PRECISION NOT NULL,
    risk_score   INTEGER      NOT NULL,
    risk_band    VARCHAR(20)  NOT NULL,
    explanations TEXT,                           -- JSON array stored as text
    features     TEXT,                           -- JSON map stored as text
    scanned_by   BIGINT       REFERENCES users(id) ON DELETE SET NULL,
    created_at   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT scan_type_chk  CHECK (scan_type IN ('MESSAGE','URL')),
    CONSTRAINT scan_band_chk  CHECK (risk_band IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    CONSTRAINT scan_label_chk CHECK (label IN ('SCAM','LEGITIMATE','UNKNOWN','MALICIOUS','SAFE'))
);

-- ── clusters ─────────────────────────────────────────────────
-- Pre-computed connected components of the indicator graph
CREATE TABLE clusters (
    id            BIGSERIAL    PRIMARY KEY,
    name          VARCHAR(255),
    report_count  INTEGER      NOT NULL DEFAULT 0,
    node_count    INTEGER      NOT NULL DEFAULT 0,
    top_indicator VARCHAR(1000),
    computed_at   TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- FK from reports back to clusters (deferred add to avoid circular dep)
ALTER TABLE reports
    ADD CONSTRAINT fk_reports_cluster
    FOREIGN KEY (cluster_id) REFERENCES clusters(id) ON DELETE SET NULL;

-- ── Indexes ──────────────────────────────────────────────────
CREATE INDEX idx_reports_hash        ON reports(content_hash);
CREATE INDEX idx_reports_cluster     ON reports(cluster_id);
CREATE INDEX idx_reports_band        ON reports(risk_band);
CREATE INDEX idx_reports_created     ON reports(created_at DESC);
CREATE INDEX idx_indicators_type_val ON indicators(type, value);
CREATE INDEX idx_edges_source        ON indicator_edges(source_id);
CREATE INDEX idx_edges_target        ON indicator_edges(target_id);
CREATE INDEX idx_scan_type           ON scan_results(scan_type);
CREATE INDEX idx_scan_created        ON scan_results(created_at DESC);
