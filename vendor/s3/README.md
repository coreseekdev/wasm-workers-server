# Prebuilt S3 Wasm workers

Two prebuilt core Wasm modules are produced from `crates/s3` (Apache-2.0, S3 semantics modeled
after S3 / Swift `s3api` / RustFS):

| Artifact | Purpose | Imports | Persistence |
|---|---|---|---|
| `prebuilt/s3.wasm` | Hosted worker run by `wws` (native business port or browser lab bridge) | `wasi_snapshot_preview1`, `wws_http` | `std::fs` (WASI FS): host preopen dir or browser OPFS |
| `prebuilt/s3-wasi.wasm` | Pure WASI Preview1 CLI module for standalone `wasmtime run` testing | **only** `wasi_snapshot_preview1` | `std::fs` (WASI FS): `--dir HOST::/data` preopen |

## Pure WASI CLI testing (no browser, no `wws` server)

Build artifacts and run the 17-case scenario suite via the official `wasmtime` CLI:

```bash
vendor/s3/scripts/build.sh
python3 vendor/s3/scripts/wasi-s3-cli.py --self-test
```

`wasi-s3-cli.py` uses a persistent `wasmtime` process with `--dir <host_dir>::/data` and sends
SigV4-signed binary request frames over stdin, checking responses and the actual files written
to the host directory.

### Frame protocol on stdin/stdout

Each request on stdin:

```text
[4 bytes LE meta_len][meta_len UTF-8 JSON][body_len raw bytes]
meta JSON: {"method": "PUT", "path": "/s3/bucket/key?list-type=2", "headers": [["k","v"]], "body_len": 123}
```

Each response on stdout:

```text
[4 bytes LE meta_len][meta_len UTF-8 JSON {status, headers, body_len}][body_len raw bytes]
```

Multiple frames can be sent sequentially in one Wasmtime process (state persists on `/data`),
or a single batch of frames can be piped in and piped out until EOF. If a handler rejects a
request before consuming its body, remaining body bytes are drained so framing stays aligned.

### Direct `wasmtime` invocation / ad-hoc requests

```bash
# Ad-hoc CLI request with SigV4 signing
python3 vendor/s3/scripts/wasi-s3-cli.py --dir .s3-compat-run/wasi-data --method PUT --path /s3/my-bucket
python3 vendor/s3/scripts/wasi-s3-cli.py --dir .s3-compat-run/wasi-data --method GET --path /s3
python3 vendor/s3/scripts/wasi-s3-cli.py --dir .s3-compat-run/wasi-data --method PUT --path /s3/my-bucket
python3 vendor/s3/scripts/wasi-s3-cli.py --dir .s3-compat-run/wasi-data --method GET --path /s3/my-bucket/file.bin --body-file ./file.bin
python3 vendor/s3/scripts/wasi-s3-cli.py --dir .s3-compat-run/wasi-data --method GET --path /s3/my-bucket/file.bin --out ./out.bin

# Raw wasmtime CLI call (signed request frame prepared by your own script)
wasmtime run --env S3_PREFIX=/s3 --env S3_ROOT=/data \
  --env S3_ACCESS_KEY=wws-lab --env S3_SECRET_KEY=wws-lab-secret \
  --dir .s3-compat-run/wasi-data::/data vendor/s3/prebuilt/s3-wasi.wasm < frames.bin > out.bin
```

Basic env vars: `S3_PREFIX` (default `/s3`; `""` or `/` mounts at root), `S3_ROOT` (default `/data`),
`S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_REGION` (`us-east-1`), `S3_ALLOW_ANONYMOUS` (`1` to allow
anonymous full access — distinct from per-bucket policy public read), `S3_MIN_PART_SIZE_BYTES`,
`S3_CORS_ORIGIN`, `S3_LOCATION_CONSTRAINT`.

## Extended features

- **Tagging**: object `?tagging` GET/PUT/DELETE (max 10 tags, key 1..128 chars, value 0..256 chars,
  duplicate keys rejected with 400 `InvalidTag`; PUT returns 200, DELETE returns 204, GET on an
  untagged object returns 200 with an empty `<TagSet>`), bucket `?tagging` CRUD (GET on unset returns
  404 `NoSuchTagSet`), `x-amz-tagging` header on PutObject / CreateMultipartUpload, and
  `x-amz-tagging-directive: COPY|REPLACE` on CopyObject. Tag-only updates do not change object ETag.
  HeadObject returns `x-amz-tagging-count` when tags exist; POST form field `tagging` XML is supported.
- **Bucket Policy & public read**: `?policy` GET/PUT/DELETE (`PutBucketPolicy` returns 204 and stores
  the document verbatim; missing policy returns 404 `NoSuchBucketPolicy`). Supports `Version`,
  `Statement` (single object or array), `Effect` Allow/Deny, `Principal` (`"*"`, `{"AWS": "*"}` etc.),
  `Action` (`s3:*` / globs), `Resource` (bucket/object ARNs or `"*"`), and `Condition` operators
  `StringEquals`, `StringNotEquals`, `StringLike`, `StringNotLike`, `Null` (plus `...IfExists` forms)
  on `s3:ExistingObjectTag/<k>`, `s3:RequestTag/<k>`, `s3:prefix`, `s3:delimiter`, `s3:max-keys`,
  `aws:sourceip`, `aws:principaltype`. Signed requests with the configured owner AK/SK have full
  owner access (single-tenant model; ACL and cross-account IAM users are not modeled).
  Unsigned requests get `Identity::Anonymous` and are allowed only by a matching public policy Allow
  statement, an explicit `Allow` without Deny, or `S3_PUBLIC_READ_BUCKETS` (read-only actions).
  PublicAccessBlock `BlockPublicPolicy=true` blocks PUT of public policies (403 `AccessDenied`);
  `RestrictPublicBuckets=true` makes public policies inapplicable to anonymous requests while the
  owner retains access. Explicit policy `Deny` statements are enforced for anonymous requests.
- **Lifecycle**: `?lifecycle` PUT/GET/DELETE (PUT returns 200; GET on unset returns 404
  `NoSuchLifecycleConfiguration`; DELETE idempotently returns 204). Validates `Status`
  (`Enabled`/`Disabled` exact, case errors → 400 `MalformedXML`), `ID` (≤255 chars, no duplicates →
  `InvalidArgument`), auto-generates missing IDs (`rule-N`), rejects `Days <= 0` and non-midnight
  `Date` values, supports top-level `Prefix` or `Filter` (`Prefix`, `Tag`, `And` with Prefix/Tags)
  and preserves XML shape on GET. Execution handles current-object `Expiration` (`Days`/`Date`) and
  `AbortIncompleteMultipartUpload` (`DaysAfterInitiation`) for non-versioned objects. Expiry for
  `Days=N` is `midnight_utc(mtime) + (N+1) days` (matches s3-tests `x-amz-expiration` checks). Matching
  objects expose `x-amz-expiration: expiry-date="...", rule-id="..."` on PutObject/HeadObject/GetObject.
  Execution runs lazily on bucket GET requests (throttled by `S3_LIFECYCLE_INTERVAL_SECS`, disable
  with `S3_LIFECYCLE_AUTO_RUN=0`) or deterministically on demand via signed `POST /<bucket>?lifecycle-run`
  (owner only) returning `<ExpiredObjects>` and `<AbortedMultipartUploads>`. Non-current version
  expiration and `Transition` / storage-class tiering rules are stored/validated for CRUD only and not
  executed in the single-version STANDARD model.
- **Runtime emulation profiles & per-feature switches (same Wasm binary, multiple dialects)**:
  Set `S3_EMULATE_PROFILE` (`s3` default, or `oss`) to choose a preset, override any single feature
  with `S3_FEAT_<FLAG>` env vars (`0`/`false` or `1`/`true`), or pass `"profile": "oss"` and/or
  `"feature_flags": {"multi_range": true, "put_if_headers": false}` to `POST /_api/v1/s3/enable`
  (`feature_flags` keys map to `S3_FEAT_<UPPER_KEY>`).
  Unless `S3_PROFILE_HEADER_SWITCH=0` (default enabled), a single running S3 Wasm instance can switch
  dialects per request via headers:
  - `x-wws-emulate-profile: s3|oss` — switch preset for that request.
  - `x-wws-feat-<flag-name>` (e.g. `x-wws-feat-multi-range: 1`, `x-wws-feat-put-if-headers: 0`) —
    override individual boolean features after the preset (`_` in flag key becomes `-` in header).

  Flag table (key → env `S3_FEAT_<UPPER>` / header `x-wws-feat-<kebab>`):

  | Flag key | `s3` preset | `oss` preset | Behavior |
  |---|---|---|---|
  | `put_if_headers` | `1` | `0` | When `0`, PutObject rejects `If-Modified-Since`/`If-Unmodified-Since`/`If-Match`/`If-None-Match` with `400 NotImplemented` and `<Header>` tag (OSS behavior); when `1`, S3 `If-Match`/`If-None-Match` preconditions run atomically at commit |
  | `forbid_overwrite_oss` | `0` | `1` | Honor `x-oss-forbid-overwrite: true` (`409 FileAlreadyExists` on existing key) |
  | `multi_range` | `0` | `1` | Support multi-range `multipart/byteranges` responses (max 50 ranges); when `0`, multi-range Range headers return `200` full object |
  | `multi_range_header_gate` | `0` | `1` | When `multi_range=1`, require `x-oss-multi-range-behavior: multi-range` header to trigger multi-range; when `0`, trigger without the extra header |
  | `unsatisfiable_range_416` | `1` | `0` | `1`: unsatisfiable numeric range (`start >= size`, `bytes=-0`, empty object range) → `416 InvalidRange` with `Content-Range: bytes */size`. `0`: return `200` full object per official OSS GetObject doc wording. Malformed syntax (`bytes=abc`, non-byte units, reversed `bytes=5-2`) returns `200` full object in both |
  | `conditional_oss_combine` | `0` | `1` | `0`: RFC 7232 precedence (`If-None-Match` header suppresses `If-Modified-Since`, `If-Match` suppresses `If-Unmodified-Since`). `1`: OSS combines date and ETag conditions independently (e.g. non-matching `If-None-Match` + matching `If-Modified-Since` → `304`) |
  | `response_overrides_200_only` | `0` | `1` | `1`: `response-content-*` query overrides apply only on HTTP `200` and non-anonymous requests (official OSS rule). `0`: also apply on `206` and anonymous GETs |
  | `crc64ecma_header` | `0` | `1` | Emit `x-oss-hash-crc64ecma` as **decimal uint64** CRC-64/XZ (reflected poly `0xC96C5795D7870F42`, init/xorout all-ones — distinct from S3 CRC64NVME base64!). Computed on PutObject, UploadPart, PostObject and CompleteMultipartUpload (complete only when all parts have CRC64); returned on GetObject/HeadObject including Range GETs (whole-object CRC per OSS doc); omitted on CopyObject-derived objects per OSS doc |
  | `oss_vendor_headers` | `0` | `1` | Emit `x-oss-request-id`, `Server: AliyunOSS`, object `x-oss-object-type: Normal` and HeadObject `x-oss-storage-class: Standard` |
  | `oss_v1_auth` | `0` | `1` | Accept OSS V1 `Authorization: OSS <AK>:<base64-HMAC-SHA1>` and V1 presigned URLs (`OSSAccessKeyId`/`Expires`/`Signature`), with `x-oss-*` canonical headers, canonical subresources (`?tagging`, `uploadId=...`, `acl` etc.), `Date`/`x-oss-date` validation (missing/malformed → `403 AccessDenied`, >15 min skew → `403 RequestTimeTooSkewed`), bad header format → `400 InvalidArgument`, wrong AK → `403 InvalidAccessKeyId`, bad signature → `403 SignatureDoesNotMatch`. `x-oss-security-token` participates in signing; STS token issuance/validation itself is not modeled. When `0`, `OSS ...` Authorization → `400 InvalidArgument` |
  | `oss_copy_headers` | `0` | `1` | Also accept `x-oss-copy-source` and `x-oss-copy-source-range` for CopyObject / UploadPartCopy |

- **Range, conditionals and presigned URLs (base semantics)**:
  - GetObject/HeadObject honor `If-Match`/`If-Modified-Since`/`If-None-Match`/`If-Unmodified-Since`
    (weak `W/` ETags accepted on `If-None-Match`) with `304` carrying ETag/Last-Modified and `412`
    carrying ETag. `If-Range` (ETag or HTTP date) honored: mismatch returns `200` full body instead of `206`.
    Single ranges support `bytes=a-b`, `bytes=a-`, `bytes=-suffix`.
  - Presigned SigV4 URLs enforce `1 <= X-Amz-Expires <= 604800` (outside range → `403 AccessDenied`) and
    support presigned `UploadPart` (`PUT ?partNumber=N&uploadId=...`). Presigned requests carry
    `Identity::Owner` (credentials of the signer), so they are not blocked by anonymous-only policy checks.
  - Virtual-host style bucket addressing: set `S3_VIRTUAL_HOST_SUFFIX` (e.g. `s3.localhost`); a request
    with `Host: <bucket>.s3.localhost` maps path (after `S3_PREFIX`) directly to `<key>`. Best paired
    with root mount (`S3_PREFIX=""`) so canonical URI matches AWS virtual-host style (`/<key>`).
- **Quotas and per-key concurrency locking**: enforced per-bucket (`S3_MAX_BUCKET_BYTES`,
  `S3_MAX_BUCKET_OBJECTS`), global total bytes (`S3_MAX_TOTAL_BYTES`), active multipart uploads
  per bucket (`S3_MAX_MULTIPART_UPLOADS`), and max part number (`S3_MAX_PARTS_PER_UPLOAD`, default 10000).
  All size/count quotas default to `0` = unlimited and compute usage lazily only when configured.
  Quota violations return `403 QuotaExceeded` before commit; failed/quota-rejected uploads remove temp
  files and never overwrite existing objects. Storage-full filesystem errors (`StorageFull`/`ENOSPC`)
  map to `507 InsufficientStorage`. Per-key filesystem lock files (`<root>/locks/<bucket>/<sha256(key)>.lock`,
  created atomically with `create_new`, stale-lock reclamation after `S3_KEY_LOCK_STALE_MS`) serialize
  only the **short commit critical section** (precondition re-check + quota check + atomic data rename +
  sidecar write) — HTTP body streaming into `.wws-tmp-*` and MPU part concatenation happen **outside** the lock
  so large concurrent uploads never starve each other on network I/O. DeleteObject and tag-only updates
  hold the lock for their tiny metadata operations. Contention past `S3_KEY_LOCK_TIMEOUT_MS` (default 10000ms)
  returns `409 OperationAborted`. Set `S3_KEY_LOCKS=0` to disable locks.
- **Write-ahead transaction journal for object commits**: committing a temp object writes a journal
  entry under `<root>/txn/` (containing `ObjectMeta`, exact byte size, nanosecond mtime and temp name)
  before renaming data into place, then writes the metadata sidecar and deletes the journal. If a crash
  or fault occurs after data rename but before sidecar write, the journal stays on disk and the next
  `read_object_meta` rolls the sidecar forward only when current data size and mtime_ns still match the
  journal; otherwise it discards the stale journal and cleans the leftover temp file. Tag metadata
  sidecars are written atomically via temp file + rename.

### Fault injection (opt-in, for testing quota/concurrency/crash behavior)

Disabled by default. Enable with `S3_FAULT_INJECTION=1` (or `"fault_injection": true` in
`POST /_api/v1/s3/enable`) or via `srv.fault.enabled = true` in Rust tests. When disabled, all
`x-wws-fault-*` / `x-wws-delay-*` request headers are ignored.

Static rules via `S3_FAULT_RULES` (comma-separated `point:status:code[:delay_ms]`, e.g.
`after_tmp_write:500:InternalError,after_data_rename:500:InternalError`) apply without request headers.

Per-request headers (active only when fault injection is enabled):

| Header | Meaning |
|---|---|
| `x-wws-fault-point` | Comma-separated points: `after_tmp_write`, `before_commit` (fail before data rename, temp file deleted, old object intact), `after_data_rename` (fail after data rename leaving WAL journal for roll-forward), `meta_write` (fail before sidecar write leaving WAL journal), `stream_read` (simulate client disconnect mid-body after `x-wws-fault-after-bytes`, default 4096 → `400 IncompleteBody`) |
| `x-wws-fault-status` | HTTP status to return (default `500`) |
| `x-wws-fault-code` | S3 error `<Code>` (default `InternalError`) |
| `x-wws-fault-enospc` | `1`/`true` → simulate disk full (`507` / `InsufficientStorage` by default) |
| `x-wws-fault-delay-ms` | Extra delay before returning the injected fault |
| `x-wws-fault-after-bytes` | Byte threshold for `stream_read` disconnect |
| `x-wws-delay-point` / `x-wws-delay-ms` | Pure delay without error (`after_tmp_write`, etc.) — useful to widen concurrency windows in race tests |

### `/s3/enable` request fields for these options

`POST /_api/v1/s3/enable` accepts the existing fields plus optional `max_bucket_bytes`,
`max_bucket_objects`, `max_total_bytes`, `max_multipart_uploads`, `max_parts_per_upload`,
`key_locks`, `key_lock_timeout_ms`, `lifecycle_auto_run`, `lifecycle_interval_secs`,
`public_read_buckets` (comma-separated bucket names or `*`), `virtual_host_suffix`,
`fault_injection` (boolean), `fault_rules` (string), `profile` (`"s3"` or `"oss"`) and
`feature_flags` (map of flag key → boolean), mapping them to the corresponding `S3_*` env vars.

### Rust integration tests

`cargo test -p wws-s3` includes `tests/wasi_std_cli.rs` covering both the Wasmtime library path
(pure WASI imports assertion + multi-frame stdio pipes) and spawning the real `wasmtime` CLI.

## Official `oss2` SDK + runtime profile verification

With `oss2` installed in `.venv-s3-tests`, run `scripts/s3-compat/verify_oss_sdk.py` to verify the same
`s3.wasm` binary under `profile: "oss"` (stock Aliyun `oss2` V1 client, CRC-64/XZ auto-verification,
V1 presigned URLs) and default `profile: "s3"` (`boto3` SigV4 plus per-request `x-wws-emulate-profile`
switching). See `scripts/s3-compat/README.md`.

## Rebuild notes for hosted `s3.wasm`

The `wws` server embeds `vendor/s3/prebuilt/s3.wasm` with `include_bytes!`, so after rebuilding
run `cargo build -p wasm-workers-server` and publish via `POST /_api/v1/s3/enable` (or the panel
S3 card) to update the served Wasm artifact.
