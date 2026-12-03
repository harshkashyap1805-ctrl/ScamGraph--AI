-- ══════════════════════════════════════════════════════════════════
-- seed_demo.sql — End-to-End Demonstration Scenario
--
-- This seed creates the EXACT scenario described in the project:
--
-- Incident A: User reports a suspicious banking URL containing "fakehdfcbank.com"
-- Incident B: Another user submits an SMS containing the same domain
-- Incident C: A third report contains a related phone number
--
-- After running this seed, the fraud graph will show:
-- - 3 incident nodes
-- - 1 domain indicator node (fakehdfcbank.com)
-- - 1 phone indicator node (+919876543210)
-- - Connections between reports that share these indicators
--
-- HOW TO RUN:
--   psql -U postgres -d scamgraph_db -f database/seed_demo.sql
-- ══════════════════════════════════════════════════════════════════

BEGIN;

-- ── Create a demo regular user ─────────────────────────────────
INSERT INTO users (username, email, password_hash, role) VALUES
('demo_user', 'demo@scamgraph.local', '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', 'USER')
ON CONFLICT (email) DO NOTHING;

-- ── Create a threat cluster for the demo ───────────────────────
INSERT INTO threat_clusters (cluster_name, primary_indicator, report_count, max_risk_score)
VALUES ('HDFC Phishing Campaign', 'fakehdfcbank.com', 3, 91.5)
ON CONFLICT DO NOTHING;

-- ── INCIDENT A: Suspicious banking URL report ──────────────────
-- A user reports: "I received an SMS asking me to verify my HDFC account
-- through this link: http://fakehdfcbank.com/secure/verify"
INSERT INTO scam_reports (user_id, report_type, raw_content, submitted_url, description, status, risk_score, risk_level, cluster_id, analyzed_at)
VALUES (
    (SELECT id FROM users WHERE email = 'demo@scamgraph.local'),
    'URL',
    'URL analysis: http://fakehdfcbank.com/secure/verify?token=abc123',
    'http://fakehdfcbank.com/secure/verify?token=abc123',
    'Received SMS asking to click this link to verify my HDFC bank account. Looks suspicious.',
    'CONFIRMED_SUSPICIOUS',
    91.5,
    'CRITICAL',
    (SELECT id FROM threat_clusters WHERE primary_indicator = 'fakehdfcbank.com'),
    NOW()
);

-- ── INCIDENT B: SMS containing the same domain ─────────────────
-- Another user submits: "URGENT: Your HDFC account blocked.
-- Verify at http://fakehdfcbank.com/kyc within 2 hours"
INSERT INTO scam_reports (user_id, report_type, raw_content, description, status, risk_score, risk_level, cluster_id, analyzed_at)
VALUES (
    (SELECT id FROM users WHERE email = 'demo@scamgraph.local'),
    'SMS',
    'URGENT: Your HDFC Bank account has been BLOCKED due to incomplete KYC!
Verify immediately at http://fakehdfcbank.com/kyc-update or account will be suspended.
Call helpline: +919876543210',
    'Suspicious SMS claiming to be from HDFC bank with urgent language.',
    'CONFIRMED_SUSPICIOUS',
    87.3,
    'CRITICAL',
    (SELECT id FROM threat_clusters WHERE primary_indicator = 'fakehdfcbank.com'),
    NOW()
);

-- ── INCIDENT C: Related phone number ───────────────────────────
-- A third user reports: "Received a call from +919876543210 claiming to be
-- HDFC bank security team, asking for my OTP"
INSERT INTO scam_reports (user_id, report_type, raw_content, phone_number, description, status, risk_score, risk_level, cluster_id, analyzed_at)
VALUES (
    NULL,  -- anonymous report
    'PHONE',
    'Received call from +919876543210 claiming to be HDFC bank security team.
The caller asked for my internet banking OTP and credit card details.
When I asked for their employee ID they hung up.',
    '+919876543210',
    'Vishing attack — caller impersonated HDFC bank security team.',
    'CONFIRMED_SUSPICIOUS',
    78.0,
    'HIGH',
    (SELECT id FROM threat_clusters WHERE primary_indicator = 'fakehdfcbank.com'),
    NOW()
);

-- ══════════════════════════════════════════════════════════════════
-- Extract indicators for each report
-- (Normally done by IndicatorExtractionService.java automatically)
-- ══════════════════════════════════════════════════════════════════

-- Indicators for Incident A
INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'URL', 'http://fakehdfcbank.com/secure/verify?token=abc123', 1.0
FROM scam_reports WHERE submitted_url IS NOT NULL AND submitted_url LIKE '%fakehdfcbank%'
  AND id = (SELECT id FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 2);

INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'DOMAIN', 'fakehdfcbank.com', 1.0
FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 2;

-- Indicators for Incident B
INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'URL', 'http://fakehdfcbank.com/kyc-update', 1.0
FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1;

INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'DOMAIN', 'fakehdfcbank.com', 1.0
FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1;

INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'PHONE', '+919876543210', 1.0
FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1;

-- Indicators for Incident C
INSERT INTO threat_indicators (report_id, indicator_type, indicator_value, confidence)
SELECT id, 'PHONE', '+919876543210', 1.0
FROM scam_reports ORDER BY id LIMIT 1;

-- ══════════════════════════════════════════════════════════════════
-- Create relationships (normally done by RelationshipEngineService)
-- ══════════════════════════════════════════════════════════════════

-- Relationship: Incident A ↔ Incident B (share domain "fakehdfcbank.com")
INSERT INTO incident_relationships (report_a_id, report_b_id, relationship_type, shared_indicator, strength_score, strength_label)
SELECT
    r1.id AS report_a_id,
    r2.id AS report_b_id,
    'SHARES_DOMAIN',
    'fakehdfcbank.com',
    80.0,
    'STRONG'
FROM
    (SELECT id FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 2) r1,
    (SELECT id FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1) r2
ON CONFLICT DO NOTHING;

-- Relationship: Incident B ↔ Incident C (share phone "+919876543210")
INSERT INTO incident_relationships (report_a_id, report_b_id, relationship_type, shared_indicator, strength_score, strength_label)
SELECT
    r1.id AS report_a_id,
    r2.id AS report_b_id,
    'SHARES_PHONE',
    '+919876543210',
    85.0,
    'STRONG'
FROM
    (SELECT id FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1) r1,
    (SELECT id FROM scam_reports ORDER BY id LIMIT 1) r2
ON CONFLICT DO NOTHING;

-- ══════════════════════════════════════════════════════════════════
-- Analyzed message for Incident B
-- ══════════════════════════════════════════════════════════════════
INSERT INTO analyzed_messages (report_id, ml_prediction, ml_confidence, risk_score, detected_patterns, risk_reasons)
SELECT
    id,
    'SCAM',
    0.93,
    87.3,
    '["URGENCY_LANGUAGE", "IMPERSONATION_BANK", "CREDENTIAL_HARVEST", "SUSPICIOUS_URL"]'::jsonb,
    '["ML model classified as SCAM (93% confidence)", "Urgency Language: Contains urgent action demand", "Bank Impersonation: Contains HDFC Bank references with suspicious link"]'::jsonb
FROM scam_reports ORDER BY id DESC LIMIT 1 OFFSET 1;

COMMIT;

-- ══════════════════════════════════════════════════════════════════
-- Verification queries — run these to confirm the demo is set up:
-- ══════════════════════════════════════════════════════════════════
SELECT 'Reports created:' AS check, COUNT(*) FROM scam_reports;
SELECT 'Indicators created:' AS check, COUNT(*) FROM threat_indicators;
SELECT 'Relationships created:' AS check, COUNT(*) FROM incident_relationships;
SELECT 'Clusters created:' AS check, COUNT(*) FROM threat_clusters;
