-- One row per connection attempt, successful or not, so a node's
-- reachability can be followed over time instead of only its latest state.
CREATE TABLE IF NOT EXISTS connection_attempts (
    id BIGSERIAL PRIMARY KEY,
    -- NULL for incoming connections that failed before the peer identified itself
    node_id BYTEA,
    ip TEXT NOT NULL,
    -- NULL for incoming connections: the peer's source port is not its listening port
    tcp_port INT,
    direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
    attempted_at TIMESTAMP NOT NULL DEFAULT NOW(),
    outcome TEXT NOT NULL,
    -- devp2p reason code, only when outcome = 'disconnect'
    disconnect_reason SMALLINT,
    detail TEXT
);

CREATE INDEX IF NOT EXISTS connection_attempts_node_id_idx
    ON connection_attempts (node_id, attempted_at);
