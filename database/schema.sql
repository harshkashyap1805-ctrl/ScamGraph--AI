-- ══════════════════════════════════════════════════════════════════
-- ScamGraph AI — PostgreSQL Database Schema
-- File: database/schema.sql
--
-- HOW TO RUN THIS:
-- Option 1 (pgAdmin): Open pgAdmin → Query Tool → Paste → Execute (F5)
-- Option 2 (psql command line):
--   psql -U postgres -c "CREATE DATABASE scamgraph_db;"
--   psql -U postgres -d scamgraph_db -f schema.sql
--
-- Run this ONCE before starting the Spring Boot application.
-- ══════════════════════════════════════════════════════════════════

-- ── Create the database (run this separately if needed) ──────────
-- CREATE DATABASE scamgraph_db;

-- ── Connect to the database ──────────────────────────────────────
-- \c scamgraph_db

-- ── Drop tables if rebuilding (careful in production!) ───────────
DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS model_predictions CASCADE;
DROP TABLE IF EXISTS incident_relationships CASCADE;
DROP TABLE IF EXISTS threat_indicators CASCADE;
DROP TABLE IF EXISTS scanned_urls CASCADE;
DROP TABLE IF EXISTS analyzed_messages CASCADE;
DROP TABLE IF EXISTS scam_reports CASCADE;
DROP TABLE IF EXISTS threat_clusters CASCADE;
DROP TABLE IF EXISTS users CASCADE;

-- ══════════════════════════════════════════════════════════════════
-- TABLE 1: users
-- Stores registered users and anonymous reporter accounts.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL UNIQUE,
    email         VARCHAR(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(20)  NOT NULL DEFAULT 'USER'
                               CHECK (role IN ('USER', 'ADMIN')),
    is_anonymous  BOOLEAN      NOT NULL DEFAULT FALSE,
    is_active     BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- Index: fast lookup by email (used every login)
CREATE INDEX idx_users_email ON users(email);
-- Index: fast lookup by username
CREATE INDEX idx_users_username ON users(username);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 2: threat_clusters
-- Groups of related incidents that share common fraud indicators.
-- Created BEFORE scam_reports because reports reference clusters.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE threat_clusters (
    id                BIGSERIAL PRIMARY KEY,
    cluster_name      VARCHAR(255),
    primary_indicator VARCHAR(2000),  -- the main shared value (e.g., domain name)
    report_count      INTEGER         NOT NULL DEFAULT 0,
    max_risk_score    DECIMAL(5,2),
    created_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ     NOT NULL DEFAULT NOW()
);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 3: scam_reports
-- The central table — every user-submitted incident report.
-- This is the main NODE in the fraud graph.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE scam_reports (
    id             BIGSERIAL PRIMARY KEY,
    user_id        BIGINT         REFERENCES users(id) ON DELETE SET NULL,
    report_type    VARCHAR(30)    NOT NULL
                                  CHECK (report_type IN ('SMS', 'URL', 'EMAIL', 'PHONE', 'WHATSAPP', 'OTHER')),
    raw_content    TEXT           NOT NULL,
    submitted_url  VARCHAR(2000),
    phone_number   VARCHAR(20),
    description    TEXT,
    status         VARCHAR(30)    NOT NULL DEFAULT 'PENDING'
                                  CHECK (status IN ('PENDING', 'ANALYZED', 'UNDER_REVIEW',
                                                    'CONFIRMED_SUSPICIOUS', 'DISMISSED')),
    risk_score     DECIMAL(5,2)   CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level     VARCHAR(10)    CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    cluster_id     BIGINT         REFERENCES threat_clusters(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ    NOT NULL DEFAULT NOW(),
    analyzed_at    TIMESTAMPTZ
);

-- Index: find all reports by a user
CREATE INDEX idx_scam_reports_user_id ON scam_reports(user_id);
-- Index: filter by status (admin moderation queue)
CREATE INDEX idx_scam_reports_status ON scam_reports(status);
-- Index: filter by risk level
CREATE INDEX idx_scam_reports_risk_level ON scam_reports(risk_level);
-- Index: order by newest first (dashboard)
CREATE INDEX idx_scam_reports_created_at ON scam_reports(created_at DESC);
-- Index: cluster membership
CREATE INDEX idx_scam_reports_cluster_id ON scam_reports(cluster_id);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 4: threat_indicators
-- Extracted fragments from each report:
-- domains, URLs, phone numbers, email addresses, keywords.
-- These are the SHARED EVIDENCE used to build the fraud graph.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE threat_indicators (
    id              BIGSERIAL PRIMARY KEY,
    report_id       BIGINT        NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    indicator_type  VARCHAR(20)   NOT NULL
                                  CHECK (indicator_type IN ('DOMAIN', 'URL', 'PHONE', 'EMAIL', 'KEYWORD', 'IP_ADDRESS')),
    indicator_value VARCHAR(2000) NOT NULL,
    confidence      DECIMAL(4,2)  DEFAULT 1.0
                                  CHECK (confidence >= 0 AND confidence <= 1),
    created_at      TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

-- ★ CRITICAL INDEX: This is the most important index in the system!
-- The relationship engine queries: "Find all reports that share this domain"
-- Without this index, every new report would require a full table scan.
CREATE INDEX idx_threat_indicators_type_value
    ON threat_indicators(indicator_type, indicator_value);

-- Index: find all indicators for a report
CREATE INDEX idx_threat_indicators_report_id ON threat_indicators(report_id);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 5: incident_relationships
-- The EDGES in the fraud graph — connections between reports.
-- Populated automatically by the RelationshipEngineService.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE incident_relationships (
    id                BIGSERIAL PRIMARY KEY,
    report_a_id       BIGINT        NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    report_b_id       BIGINT        NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    relationship_type VARCHAR(30)   NOT NULL
                                    CHECK (relationship_type IN (
                                        'SHARES_DOMAIN', 'SHARES_URL', 'SHARES_PHONE',
                                        'SHARES_EMAIL', 'SHARES_IP', 'SIMILAR_KEYWORDS'
                                    )),
    shared_indicator  VARCHAR(2000),  -- the actual shared value
    strength_score    DECIMAL(5,2)   CHECK (strength_score >= 0 AND strength_score <= 100),
    strength_label    VARCHAR(10)    CHECK (strength_label IN ('WEAK', 'MODERATE', 'STRONG')),
    created_at        TIMESTAMPTZ    NOT NULL DEFAULT NOW(),
    -- Prevent duplicate relationships between the same two reports
    UNIQUE (report_a_id, report_b_id, relationship_type, shared_indicator)
);

-- Index: find all relationships involving a specific report
CREATE INDEX idx_incident_rel_report_a ON incident_relationships(report_a_id);
CREATE INDEX idx_incident_rel_report_b ON incident_relationships(report_b_id);
-- Index: filter by strength (graph visualization filters)
CREATE INDEX idx_incident_rel_strength ON incident_relationships(strength_score DESC);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 6: analyzed_messages
-- Stores NLP analysis results for text-based reports (SMS, email, etc.)
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE analyzed_messages (
    id                 BIGSERIAL PRIMARY KEY,
    report_id          BIGINT       NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    preprocessed_text  TEXT,
    detected_patterns  JSONB        DEFAULT '[]'::jsonb,  -- e.g. ["URGENCY_LANGUAGE", "OTP_REQUEST"]
    ml_prediction      VARCHAR(20)  CHECK (ml_prediction IN ('SCAM', 'HAM', 'UNCERTAIN')),
    ml_confidence      DECIMAL(5,4),
    risk_score         DECIMAL(5,2),
    risk_reasons       JSONB        DEFAULT '[]'::jsonb,  -- human-readable explanation array
    analyzed_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_analyzed_messages_report_id ON analyzed_messages(report_id);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 7: scanned_urls
-- Stores URL feature extraction and ML classification results.
-- Note: we NEVER visit the URL — only analyze its structure.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE scanned_urls (
    id              BIGSERIAL PRIMARY KEY,
    report_id       BIGINT        NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    original_url    VARCHAR(2000) NOT NULL,
    domain          VARCHAR(255),
    subdomain       VARCHAR(255),
    tld             VARCHAR(20),
    url_features    JSONB         DEFAULT '{}'::jsonb,  -- all numeric features
    ml_prediction   VARCHAR(20)   CHECK (ml_prediction IN ('PHISHING', 'LEGITIMATE', 'UNCERTAIN')),
    ml_confidence   DECIMAL(5,4),
    risk_score      DECIMAL(5,2),
    risk_reasons    JSONB         DEFAULT '[]'::jsonb,
    scanned_at      TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_scanned_urls_report_id ON scanned_urls(report_id);
CREATE INDEX idx_scanned_urls_domain ON scanned_urls(domain);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 8: model_predictions
-- Audit trail of every ML model prediction (for transparency).
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE model_predictions (
    id                   BIGSERIAL PRIMARY KEY,
    report_id            BIGINT       NOT NULL REFERENCES scam_reports(id) ON DELETE CASCADE,
    model_name           VARCHAR(50)  NOT NULL,  -- "random_forest", "naive_bayes"
    model_version        VARCHAR(20),
    prediction_label     VARCHAR(20)  NOT NULL,
    confidence_score     DECIMAL(5,4),
    feature_importances  JSONB        DEFAULT '{}'::jsonb,  -- top features
    predicted_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_model_predictions_report_id ON model_predictions(report_id);

-- ══════════════════════════════════════════════════════════════════
-- TABLE 9: audit_logs
-- Records every admin action for accountability and security.
-- ══════════════════════════════════════════════════════════════════
CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT       NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action      VARCHAR(100) NOT NULL,  -- e.g. "MODERATE_REPORT", "DELETE_USER"
    entity_type VARCHAR(50),            -- e.g. "ScamReport", "User"
    entity_id   BIGINT,
    details     JSONB        DEFAULT '{}'::jsonb,
    ip_address  INET,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at DESC);

-- ══════════════════════════════════════════════════════════════════
-- SEED: Create a default admin user
-- Password: Admin@123 (BCrypt hash — CHANGE THIS in production!)
-- To generate a new BCrypt hash: https://bcrypt-generator.com/
-- ══════════════════════════════════════════════════════════════════
INSERT INTO users (username, email, password_hash, role, is_active)
VALUES (
    'admin',
    'admin@scamgraph.local',
    '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy',
    'ADMIN',
    TRUE
);

-- ══════════════════════════════════════════════════════════════════
-- VERIFY: Check tables were created
-- ══════════════════════════════════════════════════════════════════
SELECT table_name, pg_size_pretty(pg_total_relation_size(table_name::regclass)) AS size
FROM information_schema.tables
WHERE table_schema = 'public'
ORDER BY table_name;
