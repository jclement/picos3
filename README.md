# picos3

A tiny, single-binary, single-bucket S3-compatible object store. Zero
dependencies (Go stdlib only), objects stored as plain browsable files on
disk. Run one instance per store.

Built to be a drop-in endpoint for real S3 clients — tested against rclone
(including multipart uploads, server-side copy, and batch delete), the AWS
SDKs' signing modes, and [SnapSiphon](https://github.com/jclement).

## Quick start

```sh
picos3 --access-key mykey --secret-key mysecret --data /srv/photos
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
| `--access-key` | `PICOS3_ACCESS_KEY` | *(required)* | S3 access key ID |
| `--secret-key` | `PICOS3_SECRET_KEY` | *(required)* | S3 secret key (prefer the env var) |
| `--ro-access-key` / `--ro-secret-key` | `PICOS3_RO_ACCESS_KEY` / `_RO_SECRET_KEY` | | Optional second credential limited to GET/HEAD — hand it to browse/restore tools |
| `--listen` | `PICOS3_LISTEN` | `:9000` | Listen address |
| `--data` | `PICOS3_DATA` | `./data` | Storage directory |
| `--bucket` | `PICOS3_BUCKET` | `picos3` | The one bucket this instance serves |
| `--append-only` | `PICOS3_APPEND_ONLY` | off | Refuse overwrites and deletes of existing objects |
| `--max-size` | `PICOS3_MAX_SIZE` | `0` (unlimited) | Total store cap (live + trash), e.g. `50GB`, `1TiB` |
| `--retain` | `PICOS3_RETAIN` | `0` (off) | Soft-delete window, e.g. `30d`: deletes/overwrites keep the old version in `trash/` for this long |
| `--scrub-interval` | `PICOS3_SCRUB_INTERVAL` | `0` (off) | Periodically re-read every object and verify its checksum, e.g. `24h` |
| `--multipart-ttl` | `PICOS3_MULTIPART_TTL` | `7d` | Auto-abort multipart uploads idle this long (`0` = never) |
| `--stats` | `PICOS3_STATS` | off | Serve a public (unauthenticated) stats page at `/stats` |
| `--metrics` | `PICOS3_METRICS` | off | Serve public Prometheus metrics at `/metrics` |
| `--acme-host` | `PICOS3_ACME_HOST` | | Public hostname: fetch/renew Let's Encrypt certs automatically, listen on :443 (+ :80 for challenges) |
| `--acme-email` | `PICOS3_ACME_EMAIL` | | Contact email for Let's Encrypt |
| `--tailscale-tls` | `PICOS3_TAILSCALE_TLS` | off | Serve HTTPS with this node's `ts.net` cert, fetched from the local tailscaled (Caddy-style) |
| `--tailscale-socket` | `PICOS3_TAILSCALE_SOCKET` | platform default | tailscaled LocalAPI socket path override |
| `--region` | `PICOS3_REGION` | `us-east-1` | Region reported to clients (any region signs OK) |
| `--tls-cert` / `--tls-key` | `PICOS3_TLS_CERT` / `_KEY` | | Serve HTTPS with your own certs |
| `--log-level` | `PICOS3_LOG_LEVEL` | `info` | `debug` logs canonical requests on signature mismatches |

`--append-only` and `--max-size` make picos3 a nice ransomware-resistant backup
target: a leaked key can add data but can never destroy what's already there.
`--retain 30d` is the softer variant: normal S3 semantics, but every delete or
overwrite parks the previous version in a browsable `trash/` tree for 30 days
(restore = move the file back). Trash counts toward `--max-size` — the cap is
real disk usage — and is purged automatically as versions expire.

With `--scrub-interval 24h` the store re-reads every object daily and verifies
its MD5 (kept for multipart objects too), logging any corruption — cheap
bit-rot detection for long-lived archives.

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
- Graceful shutdown, request logging, TLS three ways: your own certs,
  automatic Let's Encrypt (`--acme-host`), or Tailscale node certs
  (`--tailscale-tls`).

## Stats page

`--stats` serves a self-contained status page at `/stats` — inline CSS + SVG,
no scripts, no external requests, light/dark aware. It shows volumes, object
counts, trash held under retention, a capacity meter, an object-size
histogram, request counters (including auth failures), and the last scrub
result — sizes and counts only, never keys or contents. Everything it shows
is pre-computed: cheap counters are maintained incrementally, the page
renders at most every 10 s, and the one tree-walk (the histogram) is cached
for 5 minutes, so hammering the page can't make the server do expensive work.

`--metrics` additionally serves the same counters in Prometheus text format
at `/metrics` (requests by method, status classes, auth failures, bytes
in/out, store/trash gauges, scrub results) — all O(1) reads, no walks.

## Deploying on a tailnet (Tailscale + TLS)

picos3 can fetch TLS certificates directly from a local `tailscaled`, the
same way Caddy does: with `--tailscale-tls` it serves HTTPS on :443 and asks
tailscaled (over its LocalAPI socket) for the node's real Let's Encrypt
certificate for `<machine>.<tailnet>.ts.net`, renewals included. Requires
MagicDNS + HTTPS certificates enabled on the tailnet; on a host that already
runs Tailscale, `picos3 --tailscale-tls ...` is all it takes.

[examples/tailscale/](examples/tailscale/) has a Docker Compose file pairing
picos3 with a Tailscale sidecar this way — reachable only from your tailnet,
but with TLS that strict clients (SnapSiphon included) trust. No ports
opened to the internet, no reverse proxy, no cert management.

## Running behind a reverse proxy / Cloudflare Tunnel

Works as-is, including the SigV4 streaming-chunked uploads: the `aws-chunked`
framing lives inside the request body, so proxies pass it through untouched,
and picos3 only canonicalizes the headers the client actually signed —
headers a proxy adds (`CF-*`, `X-Forwarded-*`) don't affect verification.
The `Host` header must reach picos3 unmodified (Cloudflare Tunnel and most
proxies preserve it; if yours rewrites it, signatures will fail). Note
Cloudflare proxies cap request body size (100 MB on free plans), so very
large uploads need a multipart-capable client or bigger limits.

## Deliberately out of scope

One bucket per process (run more instances for more stores), no S3-API
versioning (use `--retain` for time-boxed history instead; the version
history in `trash/` is filesystem-level, not exposed through the API), no
ACL/policy enforcement (one key, full access), no website hosting or
notifications. Keys map to file paths, so `a` and `a/b` can't both exist,
and keys ending in `/` (zero-byte "folder markers") are rejected.

## Service examples

- [examples/tailscale/](examples/tailscale/) — Docker Compose with a
  Tailscale sidecar (tailnet-only, real TLS)
- [examples/systemd/](examples/systemd/) — hardened systemd unit +
  environment file for bare-metal Linux
- [examples/launchd/](examples/launchd/) — LaunchDaemon plist for a Mac
  mini in a closet

One platform note: on Windows, object keys containing characters NTFS
forbids in file names (`:`, `"`, `<`, `>`, `|`, `?`, `*`) can't be stored,
since keys map directly to file paths.

## Storage layout

```
data/   objects at their key paths — browsable with plain tools
meta/   sidecar JSON (content type, etag, md5) mirroring the key tree
trash/  soft-deleted versions: trash/<key>/<timestamp>.data (with -retain)
tmp/    in-flight uploads and multipart parts
acme/   cached Let's Encrypt certificates (with -acme-host)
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
