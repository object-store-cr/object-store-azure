require "object-store"

module ObjectStore
  # Thread-safe HTTP/1.1 keep-alive connection pool used by `AzureObjectStore`.
  #
  # Alias of `ObjectStore::HttpConnectionPool` from the core `object-store`
  # shard. Reuses persistent `HTTP::Client` connections across fibers and
  # execution contexts while bounding simultaneous active connections and
  # enforcing connect, read, write, and idle timeouts.
  #
  # ```
  # pool = ObjectStore::AzureConnectionPool.new(
  #   host: "myaccount.blob.core.windows.net",
  #   tls: true,
  #   max_pool_size: 32,
  #   max_active_connections: 64,
  # )
  # pool.close
  # ```
  alias AzureConnectionPool = HttpConnectionPool
end
