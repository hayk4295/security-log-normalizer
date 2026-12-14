# Security Log Normalizer

Convert local audit exports into one JSON Lines schema. This Python 3.10+ CLI
streams records, converts time to UTC, and keeps an allowlist of fields:
`timestamp`, `source`, `event_id`, `asset`, `action`. It does not connect
to a host or cloud service. No third-party packages are required.

    python security_log_normalizer.py journal.jsonl --format journal
    python security_log_normalizer.py cloudtrail.jsonl --format cloudtrail
    python security_log_normalizer.py app.jsonl --format app

Each option expects a single JSON object per line.

| Format | Expected input | Defaults |
| --- | --- | --- |
| journal | JSON Lines from a systemd journal export, with cursor, timestamp, hostname, and service identifier | Hostname is the asset; action is the service identifier prefixed by journal: |
| cloudtrail | CloudTrail event objects already extracted to individual lines; not the raw Records wrapper or a gzip archive | AWS event source is the asset; event name is the action |
| app | Custom audit lines with time, id, host, and action fields | Host and action copied into the canonical fields |

Use `-` as the input filename for stdin. Use `--source lab-audit` to
name a feed and `--asset demo-edge` if you have a verified common asset label.
A provider name is not a real host; do not force unrelated feeds onto the same
asset. The action field is a label only. In particular, the journal adapter
does not infer an event type from free-text MESSAGE fields.

Valid JSON Lines go to stdout; skip reasons and summary go to stderr. A run
returns 0 on clean input, 1 for a partial conversion, and 2 if it could not read
or write. Input is never changed. The field allowlist does not guarantee anonymity:
asset names or application actions may still identify people or systems.

## Exercise

Normalize the journal and app fixtures into separate temporary files. Inspect
how the ISO time offset is removed, and verify that MESSAGE and session data
are absent. Compare the outputs in the timeline project if you have both.

    python -m unittest discover -s . -v
