# Pure-Crystal Azure Blob Storage / ADLS Gen2 `ObjectStore` driver.
#
# Requiring `"object-store-azure"` loads the core `ObjectStore` interface
# together with `ObjectStore::AzureObjectStore` (aliased as
# `ObjectStore::Azure`), pluggable `ObjectStore::AzureCredentialsProvider`
# implementations, SharedKey HMAC-SHA256 signing (`ObjectStore::AzureSharedKey`),
# streaming Block Blob uploads (`ObjectStore::AzureBlockBlobUpload` and
# `ObjectStore::AzureWriteIO`), and `ObjectStore::AzureConnectionPool`.
#
# ```
# require "object-store-azure"
#
# store = ObjectStore::Azure.from_uri(
#   "abfss://analytics@myaccount.dfs.core.windows.net/warehouse",
#   account_key: ENV["AZURE_STORAGE_KEY"],
# )
# store.put("hello.txt", "world".to_slice)
# puts String.new(store.get("hello.txt"))
# store.close
# ```
require "object-store"
require "./object_store/azure/shared_key"
require "./object_store/azure/credentials"
require "./object_store/azure/connection_pool"
require "./object_store/azure/multipart"
require "./object_store/azure_store"
