-- Run this ONCE before starting the backend
-- psql -U postgres -f setup.sql

-- Create DB (run as superuser)
CREATE DATABASE nids_db;

-- Connect to it
\c nids_db;

-- Main log table
CREATE TABLE IF NOT EXISTS intrusion_logs (
    id                SERIAL PRIMARY KEY,
    timestamp         TIMESTAMPTZ       NOT NULL DEFAULT NOW(),
    source_ip         VARCHAR(45)       NOT NULL DEFAULT '0.0.0.0',
    destination_ip    VARCHAR(45)       NOT NULL DEFAULT '0.0.0.0',
    protocol          VARCHAR(20)       NOT NULL DEFAULT 'unknown',
    service           VARCHAR(50)       NOT NULL DEFAULT 'unknown',
    duration          INTEGER           NOT NULL DEFAULT 0,
    src_bytes         BIGINT            NOT NULL DEFAULT 0,
    dst_bytes         BIGINT            NOT NULL DEFAULT 0,
    prediction        VARCHAR(20)       NOT NULL,
    attack_type       VARCHAR(50),
    confidence        DECIMAL(6,4),
    features          JSONB,
    raw_input         JSONB
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_logs_timestamp   ON intrusion_logs(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_logs_prediction  ON intrusion_logs(prediction);
CREATE INDEX IF NOT EXISTS idx_logs_attack_type ON intrusion_logs(attack_type) WHERE attack_type IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_logs_source_ip   ON intrusion_logs(source_ip);

\echo '✅ nids_db schema created successfully'
