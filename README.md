# object-store-azure

Standalone, pure-Crystal Azure Blob Storage / ADLS Gen2 `ObjectStore` driver built on [`object-store`](https://github.com/object-store-cr/object-store) with zero external runtime dependencies beyond OpenSSL.

## Features

- **Pluggable Azure Authentication (`AzureCredentialsProvider`):**
  - `SharedKeyAzureCredentialsProvider` — full Azure Storage REST API SharedKey HMAC-SHA256 canonicalized headers and canonicalized resource signing (`x-ms-version: 2023-11-03`, `x-ms-date`) with pre-hashed HMAC key contexts.
  - `SasAzureCredentialsProvider` — appends Shared Access Signature (SAS) query parameters to requests and `x-ms-copy-source` URLs.
  - `BearerAzureCredentialsProvider` — static OAuth2 Bearer token authentication with optional expiration tracking.
  - `ManagedIdentityAzureCredentialsProvider` — Azure IMDS (`http://169.254.169.254/metadata/identity/oauth2/token` with `Metadata: true`) supporting system-assigned and user-assigned identities (`client_id`, `object_id`, `msi_res_id`), thread-safe caching, proactive single-flight refresh, and transient retry backoff.
  - `AnonymousAzureCredentialsProvider` — public containers and unauthenticated local emulators.
- **Full `ObjectStore` Support:**
  - `get`, `get_if_exists`, `get_opts` (`If-Match` -> `PreconditionFailedError`, `If-None-Match` -> `NotModifiedError`), `get_range` (`x-ms-range: bytes=start-end`), and streaming seekable `RangeReadIO` via `open_read` / `open_read_io`.
  - `head`, `head_size`, and `exists?` parsing `Content-Length`, `ETag`, `Last-Modified`, and `x-ms-version-id`.
  - Atomic conditional writes via `put_if_absent` and `put_opts` (`PutMode::Overwrite`, `PutMode::Create` -> `If-None-Match: *`, `PutMode.update(etag)` -> `If-Match`, mapping HTTP 409/412 to `PreconditionFailedError`).
  - Paginated streaming XML `list` and `list_with_delimiter` (`EnumerationResults`, `restype=container&comp=list`).
  - Idempotent `delete`, concurrent `delete_many`, server-side `copy` / `copy_if_not_exists` (`x-ms-copy-source` with async copy polling), and `rename`.
  - Streaming Block Blob uploads (`comp=block&blockid=<base64>` + `comp=blocklist` XML commit + clean abort) via `put_multipart`, `open_write`, and automatic threshold spillover on `put` / `put_if_absent` / `put_opts`.
- **Production Transport & Ergonomics:**
  - Pooled keep-alive HTTP/1.1 connections (`AzureConnectionPool` / `HttpConnectionPool`) with connect/read/write/idle timeouts and bounded active concurrency.
  - Automatic retries with exponential backoff + jitter and `Retry-After` support on HTTP 408/429/5xx and transient network/TLS errors, plus single automatic credential invalidation & retry on HTTP 401.
  - Custom TLS context and CA certificate bundle/directory configuration.
  - Convenient `ObjectStore::Azure` alias for `ObjectStore::AzureObjectStore`, `from_uri` helpers for `az://`, `azure://`, `abfs://`, and `abfss://`, and full `ObjectStore::Registry` compatibility.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-azure:
    github: object-store-cr/object-store-azure
    version: ~> 1.0.0
```

**Requirements:**

- Crystal `>= 1.22.0`
- OpenSSL (`libssl` / `libcrypto`)

## Quick Start

`ObjectStore::Azure` is provided as a short alias for `ObjectStore::AzureObjectStore`—both names refer to the exact same class.

```crystal
require "object-store-azure"

# Construct from an ADLS Gen2 / Blob URI (reads credentials from env vars if omitted)
store = ObjectStore::Azure.from_uri(
  "abfss://analytics-lake@myaccount.dfs.core.windows.net/warehouse",
  account_key: ENV["AZURE_STORAGE_KEY"],
)

store.put("demo/hello.txt", "hello from object-store-azure".to_slice)
puts String.new(store.get("demo/hello.txt"))

# Always close the connection pool when finished with long-lived stores
store.close
```

Or construct directly with `ObjectStore::AzureObjectStore.new`:

```crystal
require "object-store-azure"

store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "analytics-lake",
  prefix: "warehouse",
  account_key: ENV["AZURE_STORAGE_KEY"],
)
```

## Supported URI Schemes (`from_uri`)

`AzureObjectStore.from_uri` (or `ObjectStore::Azure.from_uri`) parses Azure Blob and Azure Data Lake Storage Gen2 URIs and forwards all optional keyword arguments to `AzureObjectStore.new`:

| Scheme | Format | Container | Account Resolution |
| --- | --- | --- | --- |
| `az://` | `az://<container>[/<prefix>]` | Host (`<container>`) | `account:` kwarg, else `ENV["AZURE_STORAGE_ACCOUNT"]` |
| `azure://` | `azure://<container>[/<prefix>]` | Host (`<container>`) | `account:` kwarg, else `ENV["AZURE_STORAGE_ACCOUNT"]` |
| `abfs://` | `abfs://<container>@<account>[.dfs.core.windows.net][/<prefix>]` | Userinfo (`<container>`) | `account:` kwarg, else first host label (`<account>`) |
| `abfss://` | `abfss://<container>@<account>[.dfs.core.windows.net][/<prefix>]` | Userinfo (`<container>`) | `account:` kwarg, else first host label (`<account>`) |

`abfs://` and `abfss://` also support a userinfo-less fallback (`abfs://<container>[/<prefix>]`), resolving the account from `account:` or `ENV["AZURE_STORAGE_ACCOUNT"]`. URL-encoded path segments in `<prefix>` are decoded and stripped of leading/trailing `/`.

```crystal
require "object-store-azure"

# With AZURE_STORAGE_ACCOUNT="myaccount" and AZURE_STORAGE_KEY set:
store1 = ObjectStore::Azure.from_uri("az://my-container/datasets/2026")
store2 = ObjectStore::Azure.from_uri("azure://my-container/datasets/2026")

# Account inferred from URI host:
store3 = ObjectStore::Azure.from_uri("abfs://my-container@myaccount.dfs.core.windows.net/bronze")
store4 = ObjectStore::Azure.from_uri("abfss://my-container@myaccount.dfs.core.windows.net/silver")
```

## Authentication & Automatic Credential Resolution

When constructing `AzureObjectStore` (via `.new` or `.from_uri`), credentials are resolved automatically in the following precedence order:

1. **Explicit `credentials_provider:`** — if passed, used directly without consulting keyword tokens or environment variables.
2. **SharedKey (`SharedKeyAzureCredentialsProvider`)** — `account_key:` argument, then `ENV["AZURE_STORAGE_KEY"]`, then `ENV["AZURE_STORAGE_ACCESS_KEY"]`.
3. **SAS Token (`SasAzureCredentialsProvider`)** — `sas_token:` argument, then `ENV["AZURE_STORAGE_SAS_TOKEN"]`.
4. **OAuth2 Bearer Token (`BearerAzureCredentialsProvider`)** — `bearer_token:` argument, then `ENV["AZURE_STORAGE_TOKEN"]`.
5. **Managed Identity (`ManagedIdentityAzureCredentialsProvider`)** — default fallback when none of the above are provided; acquires OAuth2 tokens from Azure IMDS (`http://169.254.169.254`).

Additionally, `from_uri` consults `ENV["AZURE_STORAGE_ACCOUNT"]` when `account:` is not passed and the URI does not embed an account name.

### SharedKey (Account Access Key)

```crystal
creds = ObjectStore::SharedKeyAzureCredentialsProvider.new(
  account: "myaccount",
  account_key: ENV["AZURE_STORAGE_KEY"],
)
store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "data",
  credentials_provider: creds,
)
```

### Shared Access Signature (SAS)

Leading `?` or `&` characters on the SAS query string are stripped automatically:

```crystal
store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "data",
  sas_token: "sv=2022-11-02&ss=b&srt=co&sp=rwdlacx&se=2027-01-01T00:00:00Z&sig=...",
)
```

### Static OAuth2 Bearer Token

```crystal
creds = ObjectStore::BearerAzureCredentialsProvider.new(
  access_token: ENV["AZURE_STORAGE_TOKEN"],
  expires_at: Time.utc + 1.hour,
)
store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "data",
  credentials_provider: creds,
)
```

### Managed Identity (System-Assigned & User-Assigned)

On Azure VMs, AKS, Container Apps, or App Service with Managed Identity enabled, omitting credentials automatically uses system-assigned Managed Identity via IMDS:

```crystal
# System-assigned Managed Identity (default fallback when no keys/tokens are set)
store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "data",
)
```

For **user-assigned Managed Identities** or custom IMDS settings, instantiate `ManagedIdentityAzureCredentialsProvider` explicitly with one of `client_id:`, `object_id:`, or `msi_res_id:`:

```crystal
# By Managed Identity Client ID
creds = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
  client_id: "00000000-0000-0000-0000-000000000000",
  refresh_buffer: 5.minutes,
  timeout: 2.seconds,
)

# Or by Azure AD Object ID (accessible via creds.identity_object_id)
creds_by_obj = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
  object_id: "11111111-1111-1111-1111-111111111111",
)

# Or by Azure Resource ID (msi_res_id)
creds_by_res = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
  msi_res_id: "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.ManagedIdentity/userAssignedIdentities/<name>",
)

store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "data",
  credentials_provider: creds,
)
```

`ManagedIdentityAzureCredentialsProvider` caches tokens in memory, proactively refreshes them in a single flight once within `refresh_buffer` (default `5.minutes`) while concurrent readers continue using the valid token, retries transient IMDS failures (HTTP 404, 410, 429, 5xx, and network errors up to 3 times), and automatically refreshes on HTTP 401 from Azure Storage.

### Anonymous Access (Public Containers)

```crystal
store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "public-datasets",
  credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
)
```

## Configuration (`AzureObjectStore.new` Options)

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `account` | `String` | *(required)* | Azure Storage account name (must be non-empty). |
| `container` | `String` | *(required)* | Blob container name (must be non-empty). |
| `prefix` | `String` | `""` | Optional key prefix scoped to every operation (leading/trailing `/` stripped). |
| `account_key` | `String?` | `nil` | Base64-encoded Azure Storage account key (SharedKey auth). |
| `sas_token` | `String?` | `nil` | Shared Access Signature query string (SAS auth). |
| `bearer_token` | `String?` | `nil` | Static OAuth2 Bearer access token. |
| `endpoint` | `String?` | `nil` | Custom endpoint URI (defaults to `https://<account>.blob.core.windows.net`). Supports path prefixes such as Azurite's `http://127.0.0.1:10000/devstoreaccount1`. |
| `credentials_provider` | `AzureCredentialsProvider?` | `nil` | Explicit credentials provider overriding all other credential arguments and env vars. |
| `connect_timeout` | `Time::Span` | `10.seconds` | TCP/TLS connection timeout per pooled socket. |
| `read_timeout` | `Time::Span` | `60.seconds` | Socket read timeout per HTTP request. |
| `write_timeout` | `Time::Span` | `60.seconds` | Socket write timeout per HTTP request. |
| `max_pool_size` | `Int32` | `32` | Maximum idle keep-alive connections retained in `AzureConnectionPool`. |
| `max_active_connections` | `Int32` | `64` | Maximum concurrent in-flight HTTP connections (enforced via semaphore). |
| `max_retries` | `Int32` | `4` | Maximum retry attempts on transient HTTP statuses (408/429/5xx) and network/TLS errors. |
| `base_backoff_ms` | `Int32` | `100` | Base exponential backoff delay in milliseconds (capped at 30,000 ms with 50%–100% jitter). |
| `multipart_threshold` | `Int64` | `16 MiB` (`16_777_216`) | Payload size threshold at which `put`, `put_if_absent`, `put_opts`, and `open_write` switch from single PUT to staged Block Blob upload. |
| `multipart_block_size` | `Int64` | `8 MiB` (`8_388_608`) | Size of each staged block in Block Blob multipart uploads. |
| `multipart_concurrency` | `Int32` | `4` | Maximum concurrent `Put Block` staging fibers per upload. |
| `use_tls` | `Bool?` | `nil` | Force HTTPS (`true`) or HTTP (`false`). When `nil`, inferred from `endpoint` scheme (defaulting to HTTPS). |
| `tls_context` | `OpenSSL::SSL::Context::Client?` | `nil` | Custom OpenSSL client context when TLS is enabled. |
| `ca_certificates_path` | `String?` | `nil` | Path to a CA certificate bundle file or CA certificates directory applied to the TLS context. |
| `range_chunk_size` | `Int32` | `256 KiB` (`262_144`) | Read-ahead chunk size for `RangeReadIO` returned by `open_read` / `open_read_io`. |
| `range_max_cached_chunks` | `Int32` | `16` | Maximum cached chunks per `RangeReadIO` instance (default 4 MiB per reader). |

## Operations & Usage

### Reading, Conditional Reads, and Streaming Range I/O

```crystal
# Full object reads
bytes = store.get("events/2026.parquet")
maybe = store.get_if_exists("events/missing.parquet") # => nil

# Byte-range read (x-ms-range: bytes=0-1023)
header = store.get_range("events/2026.parquet", offset: 0_i64, length: 1024_i64)

# Conditional read using ETag
meta = store.head("events/2026.parquet")
begin
  fresh = store.get_opts("events/2026.parquet", ObjectStore::GetOptions.new(if_none_match: meta.e_tag))
rescue ObjectStore::NotModifiedError
  # Unchanged since meta.e_tag (HTTP 304)
end

# Seekable streaming IO backed by cached Range fetches (no full download in RAM)
store.open_read("events/2026.parquet") do |io|
  io.seek(-8, IO::Seek::End)
  footer = Bytes.new(8)
  io.read_fully(footer)
end
```

### Atomic Conditional Writes (Compare-and-Swap)

```crystal
# Create only if blob does not already exist (If-None-Match: *)
created = store.put_if_absent("locks/leader.json", %({"owner":"node-1"}).to_slice)

# Create with PutMode::Create (raises ObjectStore::PreconditionFailedError if exists)
meta = store.put_opts("state/version.json", %({"v":1}).to_slice, mode: ObjectStore::PutMode::Create)

# Optimistic CAS update using ETag (If-Match: <etag>)
updated = store.put_opts(
  "state/version.json",
  %({"v":2}).to_slice,
  mode: ObjectStore::PutMode.update(meta.e_tag.not_nil!),
)
```

### Multipart / Block Blob Uploads

Payloads at or above `multipart_threshold` (default 16 MiB) passed to `put`, `put_if_absent`, or `put_opts` automatically stage fixed-size blocks concurrently via `PUT ?comp=block&blockid=<base64>` and commit them atomically with `PUT ?comp=blocklist`.

For streaming writes of unknown length, use `open_write` (which buffers small payloads for a single PUT and transparently spills to `AzureBlockBlobUpload` once `multipart_threshold` is reached) or `put_multipart` directly:

```crystal
# Streaming write via IO (automatically aborts if the block raises)
store.open_write("exports/report.csv") do |io|
  io.puts "id,value"
  100_000.times { |i| io.puts "#{i},#{i * 2}" }
end

# Explicit MultipartUpload control (up to 50,000 blocks per blob)
upload = store.put_multipart("exports/archive.bin")
begin
  upload.put_part(chunk1)
  upload.put_part(chunk2)
  upload.complete
rescue ex
  upload.abort
  raise ex
end
```

### Listing, Server-Side Copy, Rename, and Batch Delete

```crystal
# Flat paginated listing (sorted keys relative to store prefix)
keys = store.list(prefix: "warehouse/")

# Hierarchical listing with '/' delimiter
result = store.list_with_delimiter(prefix: "warehouse/")
result.common_prefixes # => ["warehouse/2025/", "warehouse/2026/"]
result.objects         # => Array(ObjectStore::ObjectMeta)

# Server-side copy (automatically polls if Azure reports x-ms-copy-status: pending)
store.copy("staging/batch.parquet", "curated/batch.parquet")
store.copy_if_not_exists("staging/batch.parquet", "curated/unique.parquet")

# Copy + delete
store.rename("staging/batch.parquet", "archive/batch.parquet")

# Single (idempotent on 404) and concurrent batch delete (up to 16 fibers)
store.delete("tmp/scratch.bin")
deleted_count = store.delete_many(["tmp/a.bin", "tmp/b.bin", "tmp/c.bin"])
```

## Retries, Timeouts, Connection Pooling & TLS

- **Connection Pooling:** Each `AzureObjectStore` owns an `AzureConnectionPool` (`ObjectStore::HttpConnectionPool`) bound to its target origin. Idle keep-alive connections are evicted after `DEFAULT_IDLE_TIMEOUT` (`55.seconds`), and simultaneous in-flight requests are bounded by `max_active_connections` (default `64`). Call `store.close` when shutting down to close idle sockets cleanly.
- **Retries & Backoff:** Requests automatically retry up to `max_retries` (default `4`) on HTTP `408`, `429`, and `5xx` responses as well as `IO::Error`, `IO::TimeoutError`, `Socket::Error`, and `OpenSSL::SSL::Error`. Server `Retry-After` headers (delta-seconds or HTTP-date) are respected up to `DEFAULT_MAX_BACKOFF_MS` (`30_000` ms); otherwise exponential backoff with 50%–100% jitter starting at `base_backoff_ms` (`100` ms) is applied.
- **401 Token Refresh:** On an HTTP `401 Unauthorized` response, `AzureObjectStore` calls `credentials_provider.invalidate` and retries the request once with fresh credentials.
- **TLS:** HTTPS is enabled by default. Pass `use_tls: false` for plain HTTP endpoints (such as local Azurite), `ca_certificates_path: "/path/to/ca.pem"` (file or directory) for private CAs, or a preconfigured `tls_context: OpenSSL::SSL::Context::Client.new` for custom ciphers/mTLS.

```crystal
ctx = OpenSSL::SSL::Context::Client.new
ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER

store = ObjectStore::AzureObjectStore.new(
  account: "myaccount",
  container: "secure-data",
  endpoint: "https://blob.internal.example.com",
  tls_context: ctx,
  ca_certificates_path: "/etc/ssl/certs/corp-ca.pem",
  connect_timeout: 5.seconds,
  read_timeout: 30.seconds,
  max_retries: 5,
)
```

## Local Development with Azurite Emulator

You can run against the official Microsoft [Azurite](https://github.com/Azure/Azurite) Blob Storage emulator locally using Docker (or `azurite-blob` via Node/npx):

```bash
docker run -d --rm --name azurite \
  -p 127.0.0.1:10000:10000 \
  mcr.microsoft.com/azure-storage/azurite:latest \
  azurite-blob --blobHost 0.0.0.0 --blobPort 10000 --skipApiVersionCheck
```

Azurite uses path-style URLs (`http://127.0.0.1:10000/devstoreaccount1`) and a well-known default account and SharedKey:

```crystal
require "object-store-azure"

AZURITE_ACCOUNT = "devstoreaccount1"
AZURITE_KEY     = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

store = ObjectStore::AzureObjectStore.new(
  account: AZURITE_ACCOUNT,
  container: "my-local-container",
  endpoint: "http://127.0.0.1:10000/#{AZURITE_ACCOUNT}",
  account_key: AZURITE_KEY,
)

# Make sure the container exists first (e.g. via Azure CLI or PUT /devstoreaccount1/my-local-container?restype=container)
store.put("test/hello.txt", "hello azurite".to_slice)
puts String.new(store.get("test/hello.txt"))
```

This repository also includes a full live Azurite interoperability suite in `interop/validate.cr` that boots an ephemeral Azurite instance and exercises SharedKey signing, range reads, CAS writes, listing, multipart uploads, copy/rename, and batch deletes end-to-end.

## `ObjectStore::Registry` Wiring

`AzureObjectStore` implements `ObjectStore`, so it plugs directly into `ObjectStore::Registry` for scheme-based URI routing alongside `file://`, `mem://`, `s3://`, and `gs://`:

```crystal
require "object-store-azure"

registry = ObjectStore::Registry.new

azure_store = ObjectStore::Azure.new(
  account: "myaccount",
  container: "analytics-lake",
  account_key: ENV["AZURE_STORAGE_KEY"],
)

registry.register("az", azure_store)
registry.register("azure", azure_store)
registry.register("abfs", azure_store)
registry.register("abfss", azure_store)

store, path = registry.resolve("az://warehouse/events/part-000.parquet")
data = store.get(path)
```

## Testing, Interop & Benchmarking

```bash
# Unit & mock-server spec suite
crystal spec
crystal spec -Dexecution_context

# Live Azurite interoperability suite (requires docker, container CLI, or azurite-blob/npx)
crystal run -Dexecution_context interop/validate.cr

# Benchmarks
crystal run --release bench/benchmark.cr
crystal run bench/benchmark.cr -- --json
```
