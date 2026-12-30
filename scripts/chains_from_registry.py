#!/usr/bin/env python3
"""Print SQL that names chains by network ID from the chainid.network registry.

Usage:
    curl -sSfL https://chainid.network/chains.json -o chains.json
    python3 scripts/chains_from_registry.py chains.json > rows.sql

Peers report their network ID in STATUS, which is the registry's `networkId`
(not `chainId`). Several registry entries can share one network ID: the entry
whose chainId equals the network ID wins, an ID used by a single entry gets
that entry, and an ID shared by several entries with no such match is left out
rather than guessed.

To refresh names later, put the output in a new migration: the statement
updates rows that already exist.
"""
import json
import sys
from collections import defaultdict


def quote(text):
    return "'" + text.replace("'", "''") + "'"


def main(path):
    with open(path, encoding="utf-8") as f:
        registry = json.load(f)

    by_network = defaultdict(list)
    for entry in registry:
        network_id = entry.get("networkId")
        if isinstance(network_id, int) and entry.get("name"):
            by_network[network_id].append(entry)

    rows = []
    for network_id in sorted(by_network):
        entries = by_network[network_id]
        same_id = [e for e in entries if e.get("chainId") == network_id]
        if same_id:
            chosen = same_id[0]
        elif len(entries) == 1:
            chosen = entries[0]
        else:
            continue
        rows.append(f"    ({network_id}, {quote(chosen['name'].strip())}, 'chainid.network')")

    print("INSERT INTO chains (network_id, name, source) VALUES")
    print(",\n".join(rows))
    print("ON CONFLICT (network_id, genesis, fork_id) DO UPDATE SET name = EXCLUDED.name, source = EXCLUDED.source;")


if __name__ == "__main__":
    main(sys.argv[1])
