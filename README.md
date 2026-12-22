# object-store-azure

Standalone, pure-Crystal Azure Blob Storage `ObjectStore` driver built on [`object-store`](https://github.com/object-store-cr/object-store) with zero external runtime dependencies beyond OpenSSL.

## Features

- **Pluggable Azure Authentication (`AzureCredentialsProvider`):**
  - `SharedKeyAzureCredentialsProvider`: full Azure Storage REST API SharedKey HMAC-SHA256 canonicalized headers and canonicalized resource signing (`x-ms-version: 2023-11-03`, `x-ms-date`).
  - `SasAzureCredentialsProvider`: appends Shared Access Signature (SAS) query parameters.
  - `BearerAzureCredentialsProvider`: static OAuth2 Bearer token authentication.
  - `ManagedIdentityAzureCredentialsProvider`: Azure IMDS (`http://169.254.169.254/metadata/identity/oauth2/token` with `Metadata: true`) with thread-safe caching and proactive refresh.
  - `AnonymousAzureCredentialsProvider`: public containers and local emulators (Azurite).
- **Full `ObjectStore` Support:**
  - `get`, `get_if_exists`, `get_opts` (`If-Match` -> `PreconditionFailedError`, `If-None-Match` -> `NotModifiedError`), `get_range` (`x-ms-range: bytes=start-end`), and streaming seekable `RangeReadIO` via `open_read` / `open_read_io`.
  - `head`, `head_size`, `exists?` parsing `Content-Length`, `ETag`, `Last-Modified`, and `x-ms-version-id`.
  - Atomic conditional writes via `put_if_absent` and `put_opts` (`PutMode::Create` -> `If-None-Match: *`, `PutMode.update(etag)` -> `If-Match`, mapping HTTP 409/412 to `PreconditionFailedError`).
  - Paginated XML `list` and `list_with_delimiter` (`EnumerationResults`, `comp=list&restype=container`).
  - `delete`, concurrent `delete_many`, server-side `copy` / `copy_if_not_exists` (`x-ms-copy-source`), and `rename`.
  - Streaming Block Blob uploads (`comp=block&blockid=<base64>` + `comp=blocklist` XML commit + clean abort) via `put_multipart` and `open_write`.
  - Pooled keep-alive `HTTP::Client` connections with connect/read/write timeouts and exponential backoff + jitter retries on 408/429/5xx and transient network errors.
  - `AzureObjectStore.from_uri("az://container/prefix")` and `abfs://container@account.dfs.core.windows.net/prefix` constructor helpers.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-azure:
    github: object-store-cr/object-store-azure
    branch: main
```

**Native prerequisites:** OpenSSL (`libssl` / `libcrypto`).

## Quick Example

```crystal
require "object-store-azure"

store = ObjectStore::AzureObjectStore.from_uri(
  "abfs://analytics-lake@myaccount.dfs.core.windows.net/warehouse",
  account_key: ENV["AZURE_STORAGE_KEY"],
)

store.put("demo/hello.txt", "hello from object-store-azure".to_slice)
puts String.new(store.get("demo/hello.txt"))
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release bench/benchmark.cr
crystal run bench/benchmark.cr -- --json
```
