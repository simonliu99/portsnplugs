# Synthetic fixture data

The minimal seed is the Workshop Demo example from the approved design packet. The dual-feed seed is invented.

Dual Feed Demo uses five synthetic payload files for the switch, two PDUs, UPS, and node metrics. They use reserved `.test` endpoints and `fixture-` identities. The metrics instance uses a documentation-range address, and the dated switch snapshot uses locally administered sample MAC addresses. The hub reads the payloads from disk. Fixed timestamps keep freshness tests deterministic across imports.

Training Inventory is an invented inventory-only site with three switches, three PDUs, one UPS, and five nodes. It has no links, reader bindings, or payloads.

The generic site (`generic/site.json`) is the empty default for new installs and has no sources. Its `site_id` and its image path `/app/fixtures/generic/site.json` are fixed because existing volumes are stamped with them.

The [compatibility fixtures](compat/README.md) preserve older SQLite schemas for upgrade and recovery tests.
