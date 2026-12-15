# Synthetic fixture data

The minimal seed is the Workshop Demo example from the approved design packet. The dual-feed seed is invented.

Dual Feed Demo uses five synthetic payload files for the switch, two PDUs, UPS, and node metrics. They use reserved `.test` endpoints and `fixture-` identities. The metrics instance uses a documentation-range address, and the dated switch snapshot uses locally administered sample MAC addresses. The hub reads the payloads from disk. Fixed timestamps keep freshness tests deterministic across imports.

Training Inventory is an invented inventory-only site with three switches, three PDUs, one UPS, and five nodes. It has no links, reader bindings, or payloads.

The generic site (`generic/site.json`) is the empty default for new installs and has no sources. Its `site_id` and its image path `/app/fixtures/generic/site.json` are fixed because existing volumes are stamped with them.

The NUT device file (`nut/synthetic.dev`) gives Debian's `dummy-ups` driver invented values for the readers Docker case: serial `SYNTH-NUT-0001`, status `OL`, 87% charge, 31% load and 2,400 seconds of runtime. The reader maps the `ups.status` tokens `OL` (on line), `OB` (on battery) and `OFF` (offline) from the status list in NUT's `docs/new-drivers.txt`. The hub's NUT simulator (`hub/tests/sim/nut.py`) serves the same variable names with serial `SYNTH-UPS-0001`.

The [synthetic SNMP walks](snmp/README.md) exercise Sentry3 and Sentry4 outlet discovery, generation selection, and an unsupported agent. They record the published MIB assignments used by the reader.

The synthetic Redfish peer in `hub/tests/sim/redfish.py` generates leaf certificates for test listeners and serves an invented service root, Systems collection and ComputerSystem. Its traces record read-only requests and certificate changes without storing authorization headers in packaged test logs.

The [compatibility fixtures](compat/README.md) preserve older SQLite schemas for upgrade and recovery tests.
