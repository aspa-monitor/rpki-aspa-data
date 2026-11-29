# rpki-aspa-data

Hourly validated RPKI data (ASPA and ROA payloads) from all five Regional Internet Registries, published as
GitHub Releases. Part of the ASPA validation project:

| Repo | Role |
|---|---|
| ris-routing-data | RIS / RouteViews table dumps + updates → routes / paths / adjacency |
| **rpki-aspa-data** (this) | Validated RPKI: ASPA objects, VRPs, hourly change log |
| aspa-validation | Combines both, finds ASPA invalids |
| aspa-monitor.github.io | The web portal |

## Where the data comes from
Every hour a GitHub Actions run starts [rpki-client](https://www.rpki-client.org/) (OpenBSD, version pinned in
`scripts/build-rpki-client.sh`) with the five RIR trust anchors in `config/tals/`:

| TAL | Registry |
|---|---|
| `afrinic` | AFRINIC |
| `apnic` | APNIC |
| `arin` | ARIN |
| `lacnic` | LACNIC |
| `ripe` | RIPE NCC |

rpki-client downloads every publication point below them (RRDP, with rsync as fallback), checks every
certificate, manifest, CRL and signed object, and writes the validated payloads. Its cache is kept between runs
(GitHub Actions cache), so a normal run only fetches what changed. The `.tal` and `.constraints` files are the
ones shipped with that rpki-client release.

We do not use anyone else's validated output: everything is validated from the trust anchors in this run.

## Getting the data
Latest run (always overwritten):
```
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/manifest.json
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/aspas.json
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/vrps.tsv.gz
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/changes.json
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/meta.json
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/aspa-history.json.gz
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/rpki-client.json.gz
https://github.com/aspa-monitor/rpki-aspa-data/releases/download/latest/rpki-objects.tar.gz
```
Every hourly run is also kept as a timestamped release `snapshot-YYYYMMDD-HHMM-IST` for 7 days.
The large raw-object tarball (`rpki-objects.tar.gz`) is in `latest` every hour but only in the **first snapshot of
each IST day**, so 7 days of history stay small. `latest/` in this repo holds the newest `manifest.json` and
`meta.json`.

`manifest.json` lists every asset with size and SHA-256 and carries `schema_version` (currently `1`). Consumers must
check it. A run that fails the sanity check (below) publishes nothing, so `latest` always holds the last good run.

## Files
- `aspas.json`: validated ASPA payloads, one per customer AS:
  `{"schema_version": 1, "as_of": "…+05:30", "count": N, "aspas": [{"customer_asn": 64500, "providers": [64501, 64502], "tas": ["ripe"], "expires": 1795000000}, …]}`,
  sorted by `customer_asn`, providers sorted. `tas` lists the RIR trust anchor(s) the customer's ASPA objects are
  below (`afrinic`, `apnic`, `arin`, `lacnic`, `ripe`), always a list. rpki-client merges the ASPAs of one customer
  across trust anchors, so `providers` is the union; when a customer has ASPAs under more than one RIR the entry also
  has `providers_by_ta` (e.g. `{"apnic": [2], "ripe": [1]}`). The tags come from validating the same cache once per
  TAL offline at the same evaluation time, so they match the merged list exactly.
- `vrps.tsv.gz`: validated ROA payloads with a header row: `asn, prefix, max_length, ta, expires`. Sorted IPv4 first,
  then by address, prefix length, max length, ASN. The same VRP from two trust anchors is two rows.
- `changes.json`: what changed since the previous published run (`previous_as_of`):
  `aspas.added` / `aspas.removed` (`customer_asn`, `providers`, `tas`), `aspas.changed` (`providers`, `tas`,
  `added_providers`, `removed_providers`), `vrps.added` / `vrps.removed` (`asn, prefix, max_length, ta`). A VRP whose only change is its
  expiry time is not listed. `baseline: true` means there was no previous run to compare with (lists are empty).
- `meta.json`: run summary: validator version and time, totals, change counts, `per_ta` (ASPAs per RIR with
  added / removed / changed, VRPs by RIR and address family, VRPs added / removed per RIR, and rpki-client's per-RIR object counts such as `roa_valid`,
  `aspa_valid`, `cert_valid`, `cert_non_functional`, `manifest_failed_parse`), publication-point sync results
  (`repositories`, `failed_repositories`), the sanity result and step timings.
- `aspa-history.json.gz`: when each customer AS's ASPA first appeared and every change to its provider set, since
  2023 (see [ASPA history](#aspa-history)). Per customer (`customers["<asn>"]`): `first_seen`, `last_seen`,
  `present`, `last_change`, `tas` (from the current run; `null` once the ASPA is gone) and `changes`, a list of
  `{"at", "after", "providers": [...]}` or `{"at", "after", "removed": true}`. Top level: `as_of`, `observations`,
  `sources`, `counts` (`customers_ever`, `present`, `never_changed`).
- `rpki-client.json.gz`: rpki-client's own JSON output, unchanged (includes BGPsec router keys and the list of
  non-functional CAs).
- `rpki-objects.tar.gz`: the validated signed objects (certificates, manifests, CRLs, ROAs, ASPAs, …) as rpki-client
  keeps them, one directory per repository host. rpki-client's RRDP / rsync working copies are left out.

**Times:** every time in `manifest.json`, `meta.json`, `aspas.json`, `changes.json`, release names and logs is
**IST** (UTC+05:30), written as ISO 8601 with the offset, e.g. `2026-11-28T11:00:00+05:30`. Parse it with the
offset; do not compare the text. `as_of` is when rpki-client finished validating. Exceptions: the `expires` values
are Unix seconds, and `rpki-client.json.gz` is rpki-client's original output (its `buildtime` is UTC).

## ASPA history
`aspa-history.json.gz` combines two sources:
- **Back-fill (once):** weekly samples (Mondays, the first snapshot of the day) of the
  [rpkiviews.org](https://www.rpkiviews.org/) archive, `josephine` vantage point, from January 2022. When a Monday has no
  snapshot, the next day of that week that has one is used. Each snapshot tarball
  is streamed, checked against the archive's `SHA256` file, and only its `output/rpki-client.json` is kept. That
  node's own rpki-client output is used as is: snapshots from before 2024 use an older ASPA profile that today's
  rpki-client no longer accepts, so re-validating them would lose them. The extracted samples are kept as the
  `aspa-history-samples.tar.gz` asset of the `history-backfill` release (workflow `history-backfill.yml`, run by hand),
  so the archive is downloaded only once. Thanks to rpkiviews.org (Job Snijders) for running the archive.
- **Hourly (from then on):** each `rpki.yml` run adds its own `aspas.json` as a new observation.

**July 2023 profile change:** rpki-client moved to the ASPA profile without per-address-family provider sets and
stopped accepting old-format objects; the archive drops from 92 ASPAs (2023-07-10) to 1 (2023-07-17) and operators
re-issued them over the following months. A customer that disappears between 2023-07-11 and 2023-12-31 and comes back
by 2024-06-30 is kept as **one continuous ASPA** (if its providers differ on return, that is recorded as a provider
change). A customer missing from a single weekly sample and back with the same providers a week later is also
bridged (sampling noise). Each bridged entry has `bridged: [{kind: "profile_reissue" | "one_sample_gap",
missing_from, back_at}]`, and the back-fill source records the total.

**Precision:** a change is listed with `at` (the first observation that shows it) and `after` (the observation before;
`null` for the first one). It happened in that window: up to a week for back-filled history, about an hour for hourly
history (longer if hourly runs were missed). Older samples carry no RIR tag, so `tas` is only known for ASPAs that
still exist.

## Sanity check
Before anything is published the run is rejected (exit code 2, nothing uploaded, `latest` keeps the previous run) if:
- a TAL could not be loaded, or
- any of the five RIRs produced no VRPs, or
- the number of VRPs or ASPAs fell below 90% of the previous run, or
- an ASPA could not be tagged with its RIR (a per-TAL run failed).

A broken sync looks like a mass withdrawal, which would make aspa-validation report false invalids.

## How a run works (hourly, `:00` IST)
The aspa-scheduler Worker starts `rpki.yml` at `:00` IST; the workflow's own GitHub cron (`30 * * * *` UTC) is a
backup, and `concurrency: rpki-snapshot` keeps two runs from overlapping.

1. Run the unit tests.
2. Restore the rpki-client binary, or build it once per version: `scripts/build-rpki-client.sh` builds a pinned
   LibreSSL (rpki-client needs its libtls, which Ubuntu does not package) and the pinned rpki-client from the
   OpenBSD release tarballs, both checked against their SHA-256.
3. Restore the rpki-client cache from the previous run (skipped with the `fresh` input).
4. Download the previous `latest` `vrps.tsv.gz` and `aspas.json` for the change log.
5. Run rpki-client against the five TALs (`-s 2100`: stops after 35 minutes).
6. Validate the cache again once per TAL, offline and in parallel, to tag each ASPA with its RIR.
7. Save the cache, package the raw objects, build the data files (`python -m pipeline.rpki.build`), run the sanity
   check.
8. Create the snapshot release, update `latest`, commit `latest/`, delete snapshots older than 7 days and old
   caches.

On the GitHub runner a cold sync of all five RIRs takes about 2–3 minutes and the whole run about 6 (plus
~1.5 minutes once per version to build rpki-client and LibreSSL). The validator cache is about 2 GB.

## Running locally
Needs Python 3.11+ (standard library only) and rpki-client (`brew install rpki-client` on macOS, or
`scripts/build-rpki-client.sh <prefix>` on Linux).
```
mkdir -p cache out
rpki-client -jcm -v -d "$PWD/cache" $(for t in config/tals/*.tal; do printf -- '-t %s ' "$t"; done) "$PWD/out"
python -m pipeline.rpki.build --rpki-out out --previous prev --dist dist --latest latest
python -m unittest discover -s tests -t .
```

## Licence of the data
The data is the RIRs' public RPKI repository content, validated by rpki-client. Check each RIR's relying-party
terms before redistributing it further.
