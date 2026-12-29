# Migrations

The two backends keep separate migration sets. `sqlite/` and `postgres/` are
loaded by `src/db.rs`, one set per backend. A version number names a file only
inside its own directory.

Postgres has one file SQLite does not: `0003_rate_windows`. It holds the
fixed-window counters shared by every process on that database. SQLite keeps
its counters in memory because one process owns the file. Past it, the numbers
differ by a shift of two (up to 0007), then one (0009 to 0013). From 0015 they match again:
SQLite has no 0014, and Postgres's 0014 is the offer answer. Server secrets sits at 0004 on
Postgres.

| SQLite | Postgres | Change |
|---|---|---|
| 0001_init | 0001_init | Schema |
| 0002_blobs | 0002_blobs | Blob chunks |
| 0003_recovery | 0005_recovery | Entry kind and receipt time |
| 0004_epoch_floor | 0006_epoch_floor | Epoch floor |
| 0005_sources | 0007_sources | Source buckets |
| 0006_epoch_ack | 0008_epoch_ack | Epoch acks |
| 0007_rendezvous | 0009_rendezvous | Rendezvous |
| 0008_server_secrets | 0004_server_secrets | Server secrets |
| 0009_kits | 0010_kits | Recovery kits |
| 0010_drop_kdf | 0011_drop_kdf | Drops the KDF column |
| 0011_sweep_indexes | 0012_sweep_indexes | Sweep indexes |
| 0012_rotation_due_by | 0013_rotation_due_by | Rotation due-by |
| 0013_offer_answer | 0014_offer_answer | Offer answer |
| 0015_pool_files | 0015_pool_files | Feed pool files |
| 0016_offer_files | 0016_offer_files | Offer files |
| 0017_drop_hosted | 0017_drop_hosted | Drops the hosted tables |
| 0018_chain_seqs | 0018_chain_seqs | Kit chain seq |
| 0019_recovery_budget | 0019_recovery_budget | Kit recovery state |
| 0020_drop_owner | 0020_drop_owner | Drops the owner, its seq and the waiting entries |
| 0021_pool_delete | 0021_pool_delete | Pool delete day |
| 0022_pool_key_owner | 0022_pool_key_owner | Owner of each recorded key |
| 0023_genesis_keys | 0023_genesis_keys | Genesis keys recorded |
| 0024_rekey_seq | 0024_rekey_seq | Seq of each device's last rekey |
| 0025_offer_files_source | 0025_offer_files_source | Offer files indexed by source |
| 0026_recovery_start_hash | 0026_recovery_start_hash | Start hash of each open recovery |

Compare by name, not by number. Do not renumber a file: sqlx records a checksum
per version, and a renumbered file fails on every database that already ran it.
