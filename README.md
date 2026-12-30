# Janus

<p align="center">
  <img src="https://mythologica.fr/rome/pic/janus.jpg" alt="Janus, the two-faced Roman god of doorways and transitions" width="250">
</p>

Collect all the node found on Ethereum DISCV4 protocol (but not all them are Ethereum). The nodes IP are stored in a postgres database.

## Quick Start

```
$ git clone https://github.com/cyber-coop/eth-node-finder.git
$ cp config.example.toml config.toml
$ touch node.key
$ docker compose up
```

`node.key` holds the node's private key, which is its identity on the network. Janus writes a new key to it on the first start and reuses it after, so the node keeps the same ID across restarts. Create the empty file before the first `docker compose up`, or Docker will create a directory in its place. Keep it private: it's in `.gitignore`.

## Dev

Start postgres via docker compose.
```
$ docker compose up -d postgres
```

Create your `config.toml` from `config.example.toml`.

Start `janus` to see it running. It's a single binary/process that does discovery (DISCV4), accepts incoming connections, and dials out to check node status, all sharing one node identity.
```
$ RUST_LOG=info cargo run
```

## Database migrations

Schema changes live under `migrations/` (managed with `sqlx`). `janus` applies any pending migrations itself on startup, so this is optional — mainly useful if you want to bring the schema up to date without starting the whole app, or check what's pending:
```
$ cargo install sqlx-cli --no-default-features --features postgres
$ sqlx migrate run --database-url postgres://postgres:wow@localhost:5432/blockchains
```

## Postgres

```
$ docker exec -ti postgres bash
```

Once inside the container
```
$ psql -U postgres -d blockchains
> SELECT * FROM nodes;
> SELECT * FROM nodes WHERE network_id IS NOT NULL;
```

## Reports

- `node_chains`: every node with its chain name. `chain_match` says how the name was found: `fork_id`, `genesis`, `network_id` (registry name, genesis not checked), `ambiguous_fork_id`, `other_genesis` (another chain reusing a known network ID) or `unknown`.
- `daily_stats`: for every finished UTC day, the nodes that completed a handshake with Janus, by network, genesis, fork ID, client and version. Janus fills it by itself every hour. `daily_chain_stats` adds the chain name.
- `chains`: the names. Registry names come from [chainid.network](https://chainid.network/chains.json) through `scripts/chains_from_registry.py`; to refresh them, put its output in a new migration.

```
> SELECT day, sum(nodes) FROM daily_chain_stats WHERE chain_name = 'Ethereum Mainnet' GROUP BY 1 ORDER BY 1;
> SELECT coalesce(chain_name, chain_match) AS chain, sum(nodes) FROM daily_chain_stats
  WHERE day >= '2026-12-01' AND day < '2027-01-01' GROUP BY 1 ORDER BY 2 DESC;
```

The second query adds up days, so a node seen on several days counts several times: it gives node-days, not distinct nodes. For distinct nodes over a period, query `connection_attempts` directly while it still covers the period.
