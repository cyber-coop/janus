-- One row per day and per (network, genesis, fork ID, client, version): how
-- many nodes completed a handshake with Janus that day, in either direction.
-- Janus fills in every finished UTC day by itself (see snapshot_daily_stats),
-- so reports keep working even once old connection_attempts are deleted.
-- Network, genesis, fork ID and client are the node's values when the day is
-- computed, shortly after it ends.
CREATE TABLE IF NOT EXISTS daily_stats (
    day DATE NOT NULL,
    network_id BIGINT,
    genesis BYTEA,
    fork_id BYTEA,
    -- first part of the client string, e.g. 'Geth'
    client_name TEXT,
    -- first x.y.z version in the client string, e.g. '1.13.4'
    client_version TEXT,
    nodes INT NOT NULL,
    -- distinct IPs within this row only: don't add them up across rows
    ips INT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS daily_stats_key_idx
    ON daily_stats (day, network_id, genesis, fork_id, client_name, client_version) NULLS NOT DISTINCT;

-- Days already computed, including days with no successful handshake, so a
-- day is never computed twice.
CREATE TABLE IF NOT EXISTS daily_stats_runs (
    day DATE PRIMARY KEY,
    computed_at TIMESTAMP NOT NULL DEFAULT NOW()
);

-- The snapshot reads one day of successful attempts at a time.
CREATE INDEX IF NOT EXISTS connection_attempts_success_idx
    ON connection_attempts (attempted_at) WHERE outcome = 'success';

CREATE OR REPLACE VIEW daily_chain_stats AS
SELECT s.*, c.chain_name, c.chain_match
FROM daily_stats s
CROSS JOIN LATERAL chain_of(s.network_id, s.genesis, s.fork_id) c;
