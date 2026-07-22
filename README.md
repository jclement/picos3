# picos3

A tiny, single-binary, single-bucket S3-compatible object store. Zero
dependencies (Go stdlib only), objects stored as plain browsable files on
disk. Run one instance per store.

Built to be a drop-in endpoint for real S3 clients — tested against rclone
(including multipart uploads, server-side copy, and batch delete), the AWS
SDKs' signing modes, and [SnapSiphon](https://github.com/jclement).

## Quick start

```sh
picos3 -access-key mykey -secret-key mysecret -data /srv/photos
```

Then point any S3 client at `http://localhost:9000` with path-style
addressing, bucket `picos3`:

```sh
rclone ls :s3,endpoint=http://localhost:9000,access_key_id=mykey,secret_access_key=mysecret,force_path_style=true:picos3
aws --endpoint-url http://localhost:9000 s3 ls s3://picos3/
```

## Install

```sh
# Homebrew
brew install jclement/tap/picos3

# Docker
docker run -p 9000:9000 -v picos3-data:/data \
  -e PICOS3_ACCESS_KEY=mykey -e PICOS3_SECRET_KEY=mysecret \
  ghcr.io/jclement/picos3:latest

# Go
go install github.com/jclement/picos3@latest
```

Or grab a binary from the [releases page](https://github.com/jclement/picos3/releases).

## Configuration

Every flag has a matching `PICOS3_*` environment variable; flags win.

| Flag | Env | Default | Meaning |
|---|---|---|---|
| `-access-key` | `PICOS3_ACCESS_KEY` | *(required)* | S3 access key ID |
| `-secret-key` | `PICOS3_SECRET_KEY` | *(required)* | S3 secret key (prefer the env var) |
| `-listen` | `PICOS3_LISTEN` | `:9000` | Listen address |
| `-data` | `PICOS3_DATA` | `./data` | Storage directory |
| `-bucket` | `PICOS3_BUCKET` | `picos3` | The one bucket this instance serves |
| `-append-only` | `PICOS3_APPEND_ONLY` | off | Refuse overwrites and deletes of existing objects |
| `-max-size` | `PICOS3_MAX_SIZE` | `0` (unlimited) | Total store cap, e.g. `50GB`, `1TiB` |
| `-region` | `PICOS3_REGION` | `us-east-1` | Region reported to clients (any region signs OK) |
| `-tls-cert` / `-tls-key` | `PICOS3_TLS_CERT` / `_KEY` | | Serve HTTPS |
| `-log-level` | `PICOS3_LOG_LEVEL` | `info` | `debug` logs canonical requests on signature mismatches |

`-append-only` and `-max-size` make picos3 a nice ransomware-resistant backup
target: a leaked key can add data but can never destroy what's already there.

## What's implemented

- **Auth**: SigV4 header auth, presigned URLs, and all streaming payload
  variants (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD` with per-chunk signature
  verification, unsigned trailer). Any region is accepted; the service must
  be `s3`. Payload `x-amz-content-sha256`, `Content-MD5`, and
  `x-amz-checksum-{crc32,crc32c,crc64nvme,sha1,sha256}` (header or trailer)
  are all verified when supplied.
- **Objects**: PUT / GET (Range, conditional requests, `response-*` overrides)
  / HEAD / DELETE, CopyObject, batch delete (`POST ?delete`), conditional PUT
  (`If-None-Match: *`, `If-Match`). ETags are real MD5s (multipart:
  `md5-of-md5s-N`), so client-side integrity checks work.
- **Multipart**: create / upload part / UploadPartCopy (with ranges) /
  complete / abort / list parts / list uploads.
- **Listings**: ListObjectsV2 (continuation tokens, delimiters,
  `encoding-type=url`), ListObjects v1, ListObjectVersions (returns `null`
  version IDs, and `DELETE ?versionId=null` works — so version-aware clients
  behave correctly against this unversioned store).
- **Bucket**: HeadBucket, GetBucketLocation, GetBucketVersioning,
  ListBuckets, idempotent CreateBucket, plus correct "not configured"
  responses for lifecycle / CORS / tagging / policy / encryption /
  object-lock / replication queries so SDK probes don't trip.
- Path-style **and** virtual-host-style addressing (`bucket.host`).
- `GET /healthz` liveness endpoint (no auth).
- Graceful shutdown, request logging, optional TLS.

## Deliberately out of scope

One bucket per process (run more instances for more stores), no object
versioning (the store is the latest copy; pair `-append-only` with real
backups), no ACL/policy enforcement (one key, full access), no website
hosting or notifications. Keys map to file paths, so `a` and `a/b` can't
both exist, and keys ending in `/` (zero-byte "folder markers") are
rejected.

## Storage layout

```
data/   objects at their key paths — browsable with plain tools
meta/   sidecar JSON (content type, etag) mirroring the key tree
tmp/    in-flight uploads and multipart parts
```

Everything commits via rename, so a crash never leaves a partial object
visible.

## Releasing

Tag `vX.Y.Z` and push: GitHub Actions runs goreleaser, which publishes
binaries to GitHub Releases, a formula to `jclement/homebrew-tap`, and
multi-arch images to `ghcr.io/jclement/picos3`. Requires a
`HOMEBREW_TAP_TOKEN` repo secret (fine-grained PAT, contents:write on the
tap repo).

## License

MIT
