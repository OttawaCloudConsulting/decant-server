# Inspect a stopped cache

Stop Decant cleanly. Keep it stopped throughout the scan. Use the matching
`database` and `blob_dir` paths from the same configuration or stopped copy.
Run this command from the repository root on Linux or macOS.

```sh
go run ./scripts/cache-inventory -db /srv/decant/decant.db -blobs /srv/decant/blobs
```

The command prints one JSON report to standard output. It opens SQLite
read-only and leaves staging intact. It refuses a linked database, a symlink
as the blob root, and any `-wal`, `-shm`, or `-journal` side file. If a side
file remains, preserve it with the database and recover a separate copy before
trying again. Never discard a WAL to run the scan.

| Field | Meaning |
| --- | --- |
| `catalog_bytes` | Dashboard total for distinct digests across artifact and metadata rows, including missing files. |
| `referenced_files`, `referenced_bytes` | Count and actual length of referenced files found on disk. Each shared layer counts once. |
| `missing` | Digests without a safe file at the expected path, with their catalog sizes. |
| `size_mismatches` | Referenced files whose actual `bytes` differ from their `catalog_bytes`. |
| `orphans`, `reclaimable_bytes` | Unreferenced regular files at `sha256/aa/<digest>`, where `aa` matches the first two lowercase hex digits, and their total length. |
| `staged_files`, `staged_bytes` | Partial downloads named `staging/blob-*` and their total length. |
| `unknown`, `unknown_bytes` | Other relative paths and their regular file lengths. Links and special files appear here and contribute no bytes to any total. |

All sizes are logical bytes. Disk allocation can differ. The scan checks names
and lengths without hashing contents. The estimate excludes staging and
unknown paths. This inventory-only command never deletes files or checks for
exclusive access.

A successful scan exits zero even when it finds discrepancies. A failed read,
invalid digest, negative size, or conflicting catalog sizes stops the scan
with a nonzero exit and no inventory.

## Reclaim verified orphans

First [back up and restore a copy](https://github.com/OttawaCloudConsulting/decant-docs/blob/main/docs/recovery.md). Rehearse on the
restored host with its upstreams offline. Keep the backup intact. For a
disposable rehearsal, use the [recovery prerequisites](https://github.com/OttawaCloudConsulting/decant-docs/blob/main/docs/recovery.md#rehearse-without-production-data)
and run the following command on Linux with loopback ports 19400 through 19402 free.

```sh
TRIVY_CACHE_DIR=/srv/fixtures/trivy TMPDIR=/var/tmp scripts/slice-e2e/reclaim.sh
```

Use the same build for the service and cleanup. On upgrade, verify the original
storage paths before the first start. Decant migrates the cache schema and
records the catalog ID and file identities in `.decant-catalog` under the blob
root. Inventory lists this file under `unknown`. Keep it with the tree.
On a restored copy, start and stop Decant once to register the new file
identities. Older, unpaired installations still support inventory.

1. Drain requests, disable automatic restarts, and stop Decant cleanly. Pause
   backups and all other access to the tree until verification finishes.
   Use a private local filesystem with working advisory locks. Other tools
   can bypass these locks. Avoid bind mounts, links, and shared storage.
2. Run the preview as the service account. Use physical paths without `..`.
   Save the output outside the blob directory.

   ```sh
   db=/srv/decant/decant.db
   blobs=/srv/decant/blobs
   go build -o ./cache-inventory ./scripts/cache-inventory
   ./cache-inventory -db "$db" -blobs "$blobs" -reclaim >preview.json
   jq '{orphans, reclaimable_bytes, staged_bytes, unknown}' preview.json
   ```

3. Check the digests and byte count. To remove only those files, pass the
   reviewed token explicitly. Apply needs write access for an exclusive
   database lock. SQLite still reads the database in immutable mode.

   ```sh
   token=$(jq -er '.preview' preview.json) &&
     ./cache-inventory -db "$db" -blobs "$blobs" -apply "$token"
   ```

4. Match `removed` and `reclaimed_bytes` to the preview. The other fields
   describe the inventory before removal. Run a fresh preview. Expect an
   empty `orphans` list. Restart Decant and [verify downloads and denials](https://github.com/OttawaCloudConsulting/decant-docs/blob/main/docs/recovery.md#verify-before-routing-traffic).

Preview and apply both lock the directory, read both catalogs, and check
image references. They hash each candidate and reject unsafe paths, uncertain
references, missing blobs, or mismatched sizes. Apply repeats the scan and
rechecks each file immediately before removal. It leaves staging and
unrecognized files alone. Normal service startup clears staging.

On refusal, check the storage pair, running processes, and inventory. Never
edit the marker or bypass a failed check. An interruption can leave some
orphans removed. Review a fresh preview before retrying. A token from a
different host or before a change cannot authorize the remaining files.
