# SQLite compatibility fixtures

These dumps contain synthetic Dual Feed Demo data from schema versions 1, 2, 3, and 4 and a synthetic live UPS reader from schema version 6. The migration, audit, recovery, and packaged demo tests materialize each dump into a separate SQLite database.

Regeneration requires the project's source for the corresponding schema version. That source is kept privately. A fresh clone materializes the committed SQL and uses `provenance.json` to restore the recorded journal mode and verify the schema version. The manifest also records the inputs, generation steps, and digest of each dump.

The v2 dumps preserve the legacy credential column shapes. The generation process discards the random passwords and session cookie. Tests replace the credential fields in their own copies with fresh random values before opening them with current code.
