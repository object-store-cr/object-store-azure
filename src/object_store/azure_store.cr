require "base64"
require "http/client"
require "openssl"
require "sync"
require "uri"
require "wait_group"
require "object-store"
require "./azure/shared_key"
require "./azure/credentials"
require "./azure/connection_pool"
require "./azure/multipart"

module ObjectStore
  # Standalone, pure-Crystal Azure Blob Storage / ADLS Gen2 `ObjectStore`
  # implementation (also accessible via the `ObjectStore::Azure` alias).
  #
  # ### Capabilities
  # - **Pluggable authentication** via `AzureCredentialsProvider`:
  #   `SharedKeyAzureCredentialsProvider`, `SasAzureCredentialsProvider`,
  #   `BearerAzureCredentialsProvider`, `ManagedIdentityAzureCredentialsProvider`,
  #   and `AnonymousAzureCredentialsProvider`.
  # - **Automatic credential resolution** in `#initialize`:
  #   explicit `credentials_provider:` -> `account_key:` / `AZURE_STORAGE_KEY` /
  #   `AZURE_STORAGE_ACCESS_KEY` -> `sas_token:` / `AZURE_STORAGE_SAS_TOKEN` ->
  #   `bearer_token:` / `AZURE_STORAGE_TOKEN` -> Managed Identity IMDS.
  # - **Streaming seekable reads** (`#open_read` / `#open_read_io` backed by
  #   `RangeReadIO`) and byte-range reads (`#get_range` via `x-ms-range`).
  # - **Conditional reads and atomic CAS writes** (`#get_opts`, `#put_if_absent`,
  #   `#put_opts` with `PutMode::Create` / `PutMode.update(etag)`).
  # - **Paginated XML listing** (`#list`, `#list_with_delimiter`), server-side
  #   `#copy` / `#copy_if_not_exists`, `#rename`, and concurrent `#delete_many`.
  # - **Block Blob multipart uploads** (`#put_multipart`, `#open_write`, and
  #   automatic spillover above `#multipart_threshold`).
  # - **Pooled keep-alive HTTP/1.1 transport** (`AzureConnectionPool`) with
  #   timeouts, exponential backoff + jitter retries on HTTP 408/429/5xx and
  #   network/TLS errors, and automatic 401 credential refresh.
  #
  # ```
  # require "object-store-azure"
  #
  # store = ObjectStore::Azure.from_uri(
  #   "abfss://analytics-lake@myaccount.dfs.core.windows.net/warehouse",
  #   account_key: ENV["AZURE_STORAGE_KEY"],
  # )
  # store.put("demo/hello.txt", "hello azure".to_slice)
  # puts String.new(store.get("demo/hello.txt"))
  # store.close
  # ```
  class AzureObjectStore
    include ObjectStore

    # Default TCP/TLS connection timeout (`10.seconds`).
    DEFAULT_CONNECT_TIMEOUT = 10.seconds

    # Default socket read timeout per HTTP request (`60.seconds`).
    DEFAULT_READ_TIMEOUT = 60.seconds

    # Default socket write timeout per HTTP request (`60.seconds`).
    DEFAULT_WRITE_TIMEOUT = 60.seconds

    # Default idle keep-alive connection eviction timeout (`55.seconds`).
    DEFAULT_IDLE_TIMEOUT = 55.seconds

    # Default maximum idle connections retained in `#connection_pool` (`32`).
    DEFAULT_MAX_POOL_SIZE = 32

    # Default maximum concurrent in-flight HTTP connections (`64`).
    DEFAULT_MAX_ACTIVE_CONNECTIONS = 64

    # Default maximum retry attempts for transient HTTP/network errors (`4`).
    DEFAULT_MAX_RETRIES = 4

    # Default initial exponential backoff delay in milliseconds (`100`).
    DEFAULT_BASE_BACKOFF_MS = 100

    # Maximum retry/Retry-After backoff cap in milliseconds (`30_000`).
    DEFAULT_MAX_BACKOFF_MS = 30_000_i64

    # Default payload threshold (`16 MiB`) at which uploads switch to staged Block Blob multipart.
    DEFAULT_MULTIPART_THRESHOLD = 16_i64 * 1024 * 1024 # 16 MiB

    # Default block size (`8 MiB`) for staged Block Blob uploads.
    DEFAULT_MULTIPART_BLOCK_SIZE = 8_i64 * 1024 * 1024 # 8 MiB

    # Default concurrent `Put Block` staging fibers per multipart upload (`4`).
    DEFAULT_MULTIPART_CONCURRENCY = 4

    # Default concurrent worker fibers used by `#delete_many` (`16`).
    DEFAULT_DELETE_CONCURRENCY = 16

    # Maximum duration to poll an asynchronous server-side copy (`5.minutes`).
    DEFAULT_COPY_POLL_TIMEOUT = 5.minutes

    # :nodoc:
    HEX_DIGITS = "0123456789ABCDEF"

    private UNRESERVED_OR_SLASH_TABLE = begin
      tbl = StaticArray(UInt8, 256).new(0_u8)
      ('A'.ord..'Z'.ord).each { |c| tbl[c] = 1_u8 }
      ('a'.ord..'z'.ord).each { |c| tbl[c] = 1_u8 }
      ('0'.ord..'9'.ord).each { |c| tbl[c] = 1_u8 }
      tbl['-'.ord] = 1_u8
      tbl['_'.ord] = 1_u8
      tbl['.'.ord] = 1_u8
      tbl['~'.ord] = 1_u8
      tbl['/'.ord] = 1_u8
      tbl
    end

    # Parsed page from an Azure Blob `EnumerationResults` XML response.
    struct ListPage
      # Blob metadata entries returned on this page (paths stripped of store prefix).
      getter objects : Array(ObjectMeta)

      # Common directory prefixes (`<BlobPrefix><Name>`) returned when listing with a delimiter.
      getter prefixes : Array(String)

      # Continuation marker for the next page, or `nil` when no further pages remain.
      getter next_marker : String?

      # Creates a parsed `ListPage`.
      def initialize(
        @objects : Array(ObjectMeta),
        @prefixes : Array(String),
        @next_marker : String?,
      )
      end
    end

    # Azure Storage account name.
    getter account : String

    # Target Azure Blob container name.
    getter container : String

    # Normalized key prefix applied to all operations (empty string when unscoped).
    getter prefix : String

    # Resolved base endpoint URL (for example `"https://myaccount.blob.core.windows.net"`).
    getter endpoint : String

    # Active credential provider used to authenticate outgoing requests.
    getter credentials_provider : AzureCredentialsProvider

    # Underlying keep-alive HTTP connection pool.
    getter connection_pool : AzureConnectionPool

    # Maximum retry attempts on transient HTTP statuses and transport errors.
    getter max_retries : Int32

    # Base exponential backoff delay in milliseconds.
    getter base_backoff_ms : Int32

    # Payload size threshold in bytes at which writes switch to Block Blob multipart.
    getter multipart_threshold : Int64

    # Block size in bytes for staged Block Blob uploads.
    getter multipart_block_size : Int64

    # Maximum concurrent `Put Block` fibers per multipart upload.
    getter multipart_concurrency : Int32

    # Returns `true` when requests use HTTPS/TLS.
    getter? use_tls : Bool

    # Read-ahead chunk size in bytes used by `#open_read` / `#open_read_io`.
    getter range_chunk_size : Int32

    # Maximum cached chunks per `RangeReadIO` reader opened by `#open_read` / `#open_read_io`.
    getter range_max_cached_chunks : Int32

    @base_uri : URI
    @host_header : String
    @base_path : String
    @container_resource : String
    @prefix_with_slash : String

    # Constructs an `AzureObjectStore` from an Azure Blob or ADLS Gen2 URI.
    #
    # Supported URI schemes:
    # - `az://container[/prefix]` — uses `account:` or `ENV["AZURE_STORAGE_ACCOUNT"]`.
    # - `azure://container[/prefix]` — uses `account:` or `ENV["AZURE_STORAGE_ACCOUNT"]`.
    # - `abfs://container@account[.dfs.core.windows.net][/prefix]` — infers `account`
    #   from the host's first DNS label (or falls back to `abfs://container[/prefix]`
    #   with `account:` / `ENV["AZURE_STORAGE_ACCOUNT"]`).
    # - `abfss://container@account[.dfs.core.windows.net][/prefix]` — same as `abfs://`.
    #
    # All optional keyword arguments are forwarded to `#initialize`.
    # Raises `ArgumentError` for unsupported schemes or missing container/account.
    #
    # ```
    # store = ObjectStore::AzureObjectStore.from_uri(
    #   "abfss://lake@myaccount.dfs.core.windows.net/bronze/events",
    #   account_key: ENV["AZURE_STORAGE_KEY"],
    # )
    #
    # # With AZURE_STORAGE_ACCOUNT and AZURE_STORAGE_KEY set in ENV:
    # az_store = ObjectStore::Azure.from_uri("az://lake/bronze")
    # ```
    def self.from_uri(
      uri : String,
      account : String? = nil,
      account_key : String? = nil,
      sas_token : String? = nil,
      bearer_token : String? = nil,
      endpoint : String? = nil,
      credentials_provider : AzureCredentialsProvider? = nil,
      connect_timeout : Time::Span = DEFAULT_CONNECT_TIMEOUT,
      read_timeout : Time::Span = DEFAULT_READ_TIMEOUT,
      write_timeout : Time::Span = DEFAULT_WRITE_TIMEOUT,
      max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
      max_retries : Int32 = DEFAULT_MAX_RETRIES,
      base_backoff_ms : Int32 = DEFAULT_BASE_BACKOFF_MS,
      multipart_threshold : Int64 = DEFAULT_MULTIPART_THRESHOLD,
      multipart_block_size : Int64 = DEFAULT_MULTIPART_BLOCK_SIZE,
      multipart_concurrency : Int32 = DEFAULT_MULTIPART_CONCURRENCY,
      use_tls : Bool? = nil,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
      ca_certificates_path : String? = nil,
      range_chunk_size : Int32 = RangeReadIO::DEFAULT_CHUNK_SIZE,
      range_max_cached_chunks : Int32 = RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS,
    ) : self
      parsed = URI.parse(uri)
      scheme = parsed.scheme
      resolved_account = account
      resolved_container : String? = nil

      case scheme
      when "az", "azure"
        resolved_container = parsed.host
        resolved_account ||= ENV["AZURE_STORAGE_ACCOUNT"]?
      when "abfs", "abfss"
        if user = parsed.user
          resolved_container = user
          host = parsed.host
          if host && !host.empty?
            inferred_account = host.split('.', 2).first
            resolved_account ||= inferred_account
          end
        else
          # Fallback: abfs://container/prefix with explicit account
          resolved_container = parsed.host
          resolved_account ||= ENV["AZURE_STORAGE_ACCOUNT"]?
        end
      else
        raise ArgumentError.new("AzureObjectStore.from_uri expects 'az://', 'abfs://', or 'abfss://' URI, got #{uri.inspect}")
      end

      if resolved_container.nil? || resolved_container.empty?
        raise ArgumentError.new("AzureObjectStore.from_uri requires a container name in #{uri.inspect}")
      end
      if resolved_account.nil? || resolved_account.empty?
        raise ArgumentError.new("AzureObjectStore.from_uri requires an Azure storage account (in URI, account:, or AZURE_STORAGE_ACCOUNT)")
      end

      prefix = URI.decode(parsed.path).strip('/')
      new(
        account: resolved_account,
        container: resolved_container,
        prefix: prefix,
        account_key: account_key,
        sas_token: sas_token,
        bearer_token: bearer_token,
        endpoint: endpoint,
        credentials_provider: credentials_provider,
        connect_timeout: connect_timeout,
        read_timeout: read_timeout,
        write_timeout: write_timeout,
        max_pool_size: max_pool_size,
        max_active_connections: max_active_connections,
        max_retries: max_retries,
        base_backoff_ms: base_backoff_ms,
        multipart_threshold: multipart_threshold,
        multipart_block_size: multipart_block_size,
        multipart_concurrency: multipart_concurrency,
        use_tls: use_tls,
        tls_context: tls_context,
        ca_certificates_path: ca_certificates_path,
        range_chunk_size: range_chunk_size,
        range_max_cached_chunks: range_max_cached_chunks,
      )
    end

    # RFC 3986 path encoding preserving `/` separators for Azure blob names.
    #
    # Unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) and `/`
    # are left untouched; all other bytes are uppercase percent-encoded.
    #
    # ```
    # ObjectStore::AzureObjectStore.encode_blob_path("dir/my file+1.parquet")
    # # => "dir/my%20file%2B1.parquet"
    # ```
    def self.encode_blob_path(path : String) : String
      len = path.bytesize
      return path if len == 0
      ptr = path.to_unsafe
      tbl = UNRESERVED_OR_SLASH_TABLE.to_unsafe

      encode_count = 0
      i = 0
      while i < len
        encode_count += 1 if tbl[ptr[i]] == 0_u8
        i += 1
      end
      return path if encode_count == 0

      out_len = len + (encode_count << 1)
      hex = HEX_DIGITS.to_unsafe
      String.new(out_len) do |buf|
        w = 0
        j = 0
        while j < len
          b = ptr[j]
          if tbl[b] != 0_u8
            buf[w] = b
            w += 1
          else
            buf[w] = '%'.ord.to_u8
            buf[w + 1] = hex[b >> 4]
            buf[w + 2] = hex[b & 0x0f_u8]
            w += 3
          end
          j += 1
        end
        {w, w}
      end
    end

    # Parses an Azure Blob Storage XML `EnumerationResults` response into a `ListPage`.
    #
    # When `strip_prefix` is non-empty, matching leading prefixes are stripped
    # from returned blob and `BlobPrefix` names.
    #
    # ```
    # page = ObjectStore::AzureObjectStore.parse_list_xml(xml_body, strip_prefix: "warehouse/")
    # page.objects.map(&.path)
    # page.next_marker
    # ```
    def self.parse_list_xml(xml_body : String, strip_prefix : String = "") : ListPage
      scanner = ListXmlScanner.new(xml_body)
      scanner.parse_list_page(strip_prefix: strip_prefix)
    end

    # Fast, spec-compliant single-pass SWAR streaming UTF-8 XML scanner for
    # Azure Blob Storage `EnumerationResults` payloads. Keeps `pos` in a local
    # register, scans 8 bytes at a time for `<`, `&`, and non-ASCII bytes,
    # avoids libxml2 DOM / tag / integer / HTTP-date allocations, and caches
    # repeated 29-byte RFC 1123 timestamps via a 1-slot raw-byte cache.
    private struct ListXmlScanner
      @ptr : UInt8*
      @len : Int32
      @pos : Int32

      private macro pack_u16_le(s, off = 0)
        ({{s.chars[off].ord}}_u16 | ({{s.chars[off + 1].ord}}_u16 << 8))
      end

      private macro pack_u32_le(s, off = 0)
        ({{s.chars[off].ord}}_u32 | ({{s.chars[off + 1].ord}}_u32 << 8) | ({{s.chars[off + 2].ord}}_u32 << 16) | ({{s.chars[off + 3].ord}}_u32 << 24))
      end

      private macro pack_u64_le(s, off = 0)
        ({{s.chars[off].ord}}_u64 | ({{s.chars[off + 1].ord}}_u64 << 8) | ({{s.chars[off + 2].ord}}_u64 << 16) | ({{s.chars[off + 3].ord}}_u64 << 24) |
         ({{s.chars[off + 4].ord}}_u64 << 32) | ({{s.chars[off + 5].ord}}_u64 << 40) | ({{s.chars[off + 6].ord}}_u64 << 48) | ({{s.chars[off + 7].ord}}_u64 << 56))
      end

      @[AlwaysInline]
      protected def self.load_u16(p : UInt8*) : UInt16
        v = uninitialized UInt16
        Intrinsics.memcpy(pointerof(v).as(UInt8*), p, 2_u32, false)
        v
      end

      @[AlwaysInline]
      protected def self.load_u32(p : UInt8*) : UInt32
        v = uninitialized UInt32
        Intrinsics.memcpy(pointerof(v).as(UInt8*), p, 4_u32, false)
        v
      end

      @[AlwaysInline]
      protected def self.load_u64(p : UInt8*) : UInt64
        v = uninitialized UInt64
        Intrinsics.memcpy(pointerof(v).as(UInt8*), p, 8_u32, false)
        v
      end

      private macro eq_lit?(p, literal)
        {% if flag?(:big_endian) %}
          (LibC.memcmp({{p}}, {{literal}}.to_unsafe, {{literal.bytesize}}) == 0)
        {% elsif literal.bytesize == 4 %}
          (ListXmlScanner.load_u32({{p}}) == pack_u32_le({{literal}}, 0))
        {% elsif literal.bytesize == 5 %}
          (ListXmlScanner.load_u32({{p}}) == pack_u32_le({{literal}}, 0) && ({{p}})[4] == {{literal.chars[4].ord}}_u8)
        {% elsif literal.bytesize == 6 %}
          (ListXmlScanner.load_u32({{p}}) == pack_u32_le({{literal}}, 0) && ListXmlScanner.load_u16({{p}} + 4) == pack_u16_le({{literal}}, 4))
        {% elsif literal.bytesize == 8 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0))
        {% elsif literal.bytesize == 9 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ({{p}})[8] == {{literal.chars[8].ord}}_u8)
        {% elsif literal.bytesize == 10 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u16({{p}} + 8) == pack_u16_le({{literal}}, 8))
        {% elsif literal.bytesize == 11 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u32({{p}} + 7) == pack_u32_le({{literal}}, 7))
        {% elsif literal.bytesize == 12 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u32({{p}} + 8) == pack_u32_le({{literal}}, 8))
        {% elsif literal.bytesize == 13 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u64({{p}} + 5) == pack_u64_le({{literal}}, 5))
        {% elsif literal.bytesize == 14 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u64({{p}} + 6) == pack_u64_le({{literal}}, 6))
        {% elsif literal.bytesize == 15 %}
          (ListXmlScanner.load_u64({{p}}) == pack_u64_le({{literal}}, 0) && ListXmlScanner.load_u64({{p}} + 7) == pack_u64_le({{literal}}, 7))
        {% else %}
          (LibC.memcmp({{p}}, {{literal}}.to_unsafe, {{literal.bytesize}}) == 0)
        {% end %}
      end

      @[AlwaysInline]
      protected def self.eq_29?(a : UInt8*, b : UInt8*) : Bool
        {% unless flag?(:big_endian) %}
          ((load_u64(a) ^ load_u64(b)) |
            (load_u64(a + 8) ^ load_u64(b + 8)) |
            (load_u64(a + 16) ^ load_u64(b + 16)) |
            (load_u64(a + 21) ^ load_u64(b + 21))) == 0_u64
        {% else %}
          LibC.memcmp(a, b, 29) == 0
        {% end %}
      end

      # 8-byte SWAR scan for `'<'` (`0x3C`).
      @[AlwaysInline]
      protected def self.find_lt(ptr : UInt8*, len : Int32, from : Int32) : Int32
        p = from
        {% unless flag?(:big_endian) %}
          limit = len - 8
          while p <= limit
            w = load_u64(ptr + p)
            x = w ^ 0x3C3C3C3C3C3C3C3C_u64
            m = (x &- 0x0101010101010101_u64) & ~x & 0x8080808080808080_u64
            if m != 0_u64
              return p + (m.trailing_zeros_count >> 3).to_i32
            end
            p += 8
          end
        {% end %}
        while p < len
          return p if ptr[p] == '<'.ord.to_u8
          p += 1
        end
        -1
      end

      # 8-byte SWAR scan for `'>'` (`0x3E`).
      @[AlwaysInline]
      protected def self.find_gt(ptr : UInt8*, len : Int32, from : Int32) : Int32
        p = from
        {% unless flag?(:big_endian) %}
          limit = len - 8
          while p <= limit
            w = load_u64(ptr + p)
            x = w ^ 0x3E3E3E3E3E3E3E3E_u64
            m = (x &- 0x0101010101010101_u64) & ~x & 0x8080808080808080_u64
            if m != 0_u64
              return p + (m.trailing_zeros_count >> 3).to_i32
            end
            p += 8
          end
        {% end %}
        while p < len
          return p if ptr[p] == '>'.ord.to_u8
          p += 1
        end
        -1
      end

      @[AlwaysInline]
      protected def self.skip_after_gt(ptr : UInt8*, len : Int32, from : Int32) : Int32
        gt = find_gt(ptr, len, from)
        gt >= 0 ? gt + 1 : len
      end

      # Single-pass 8-byte SWAR leaf text scanner: finds `'<'` while
      # simultaneously checking for `'&'` (XML entity) and any non-ASCII byte
      # (`>= 0x80`).
      @[AlwaysInline]
      protected def self.scan_leaf_text(ptr : UInt8*, len : Int32, start : Int32) : {Int32, Bool, Bool}
        p = start
        amp_acc = 0_u64
        hi_acc = 0_u64
        {% unless flag?(:big_endian) %}
          limit = len - 8
          while p <= limit
            w = load_u64(ptr + p)
            x_lt = w ^ 0x3C3C3C3C3C3C3C3C_u64
            m_lt = (x_lt &- 0x0101010101010101_u64) & ~x_lt & 0x8080808080808080_u64
            if m_lt != 0_u64
              idx = (m_lt.trailing_zeros_count >> 3).to_i32
              if idx > 0
                byte_mask = (1_u64 << (idx << 3)) &- 1_u64
                hi_acc |= (w & byte_mask)
                x_amp = w ^ 0x2626262626262626_u64
                m_amp = (x_amp &- 0x0101010101010101_u64) & ~x_amp & 0x8080808080808080_u64
                amp_acc |= (m_amp & byte_mask)
              end
              return {p + idx, amp_acc != 0_u64, (hi_acc & 0x8080808080808080_u64) == 0_u64}
            end
            hi_acc |= w
            x_amp = w ^ 0x2626262626262626_u64
            amp_acc |= (x_amp &- 0x0101010101010101_u64) & ~x_amp & 0x8080808080808080_u64
            p += 8
          end
        {% end %}
        while p < len
          c = ptr[p]
          break if c == '<'.ord.to_u8
          amp_acc |= 1_u64 if c == '&'.ord.to_u8
          hi_acc |= (c & 0x80_u8).to_u64
          p += 1
        end
        {p, amp_acc != 0_u64, (hi_acc & 0x8080808080808080_u64) == 0_u64}
      end

      @[AlwaysInline]
      protected def self.make_string(p : UInt8*, n : Int32, is_ascii : Bool) : String
        return "" if n <= 0
        if is_ascii
          String.new(n) do |buf|
            Intrinsics.memcpy(buf, p, n.to_u32, false)
            {n, n}
          end
        else
          String.new(n) do |buf|
            Intrinsics.memcpy(buf, p, n.to_u32, false)
            {n, 0}
          end
        end
      end

      def initialize(xml : String)
        @ptr = xml.to_unsafe
        @len = xml.bytesize
        @pos = 0
        # Skip optional UTF-8 BOM
        if @len >= 3 && @ptr[0] == 0xEF_u8 && @ptr[1] == 0xBB_u8 && @ptr[2] == 0xBF_u8
          @pos = 3
        end
      end

      def parse_list_page(strip_prefix : String) : ListPage
        ptr = @ptr
        len = @len
        pos = @pos

        estimated_objects = len >= 512 ? Math.min(len // 240, 4096) : 8
        objects = Array(ObjectMeta).new(estimated_objects)
        prefixes = [] of String
        next_marker : String? = nil

        strip_prefix_ptr = strip_prefix.to_unsafe
        strip_prefix_len = strip_prefix.bytesize

        # 1-slot raw-byte cache for 29-byte RFC 1123 Last-Modified dates
        lm_cache_valid = false
        lm_cache_off = 0
        lm_cache_time : Time? = nil

        depth = 0
        in_blobs = false
        in_blob = false
        in_properties = false
        in_blob_prefix = false

        blob_has_name = false
        blob_name = ""
        blob_size = 0_i64
        blob_last_mod : Time? = nil
        blob_etag : String? = nil
        blob_version : String? = nil

        while pos < len
          if ptr[pos] != '<'.ord.to_u8
            lt = ListXmlScanner.find_lt(ptr, len, pos)
            break if lt < 0
            pos = lt
          end
          pos += 1
          break if pos >= len

          b = ptr[pos]

          # --- Ultra-fast hot paths for canonical Azure Blob XML tags ---
          if in_properties && depth == 4
            if b == 'L'.ord.to_u8 && pos + 14 <= len && eq_lit?(ptr + pos, "Last-Modified>")
              pos += 14
              if pos + 45 <= len && ptr[pos + 29] == '<'.ord.to_u8 && ptr[pos + 30] == '/'.ord.to_u8
                if lm_cache_valid && ListXmlScanner.eq_29?(ptr + pos, ptr + lm_cache_off)
                  blob_last_mod = lm_cache_time
                  pos = ptr[pos + 44] == '>'.ord.to_u8 ? pos + 45 : ListXmlScanner.skip_after_gt(ptr, len, pos + 31)
                  next
                elsif parsed_t = AzureObjectStore.parse_imf_fixdate_29(ptr + pos)
                  lm_cache_valid = true
                  lm_cache_off = pos
                  lm_cache_time = parsed_t
                  blob_last_mod = parsed_t
                  pos = ptr[pos + 44] == '>'.ord.to_u8 ? pos + 45 : ListXmlScanner.skip_after_gt(ptr, len, pos + 31)
                  next
                end
              end
              @pos = pos
              blob_last_mod = read_leaf_http_time(close_name_len: 13)
              pos = @pos
              next
            elsif b == 'E'.ord.to_u8 && pos + 5 <= len && eq_lit?(ptr + pos, "Etag>")
              pos += 5
              @pos = pos
              val = read_leaf_string(strip_ws: true, close_name_len: 4)
              pos = @pos
              blob_etag = val unless val.empty?
              next
            elsif b == 'C'.ord.to_u8 && pos + 15 <= len && eq_lit?(ptr + pos, "Content-Length>")
              pos += 15
              p = pos
              while p < len && ptr[p] <= 0x20_u8
                p += 1
              end
              val_u64 = 0_u64
              d_start = p
              while p < len
                d = ptr[p] &- '0'.ord.to_u8
                break if d > 9_u8
                val_u64 = val_u64 &* 10_u64 &+ d.to_u64
                p += 1
              end
              while p < len && ptr[p] <= 0x20_u8
                p += 1
              end
              if p > d_start && p + 1 < len && ptr[p] == '<'.ord.to_u8 && ptr[p + 1] == '/'.ord.to_u8
                blob_size = val_u64.to_i64!
                exp_gt = p + 16
                pos = (exp_gt < len && ptr[exp_gt] == '>'.ord.to_u8) ? exp_gt + 1 : ListXmlScanner.skip_after_gt(ptr, len, p + 2)
              else
                @pos = pos
                blob_size = read_leaf_i64(close_name_len: 14)
                pos = @pos
              end
              next
            elsif b == '/'.ord.to_u8 && pos + 12 <= len && eq_lit?(ptr + pos, "/Properties>")
              pos += 12
              in_properties = false
              depth = 3
              next
            end
          elsif in_blob && depth == 3
            if b == 'N'.ord.to_u8 && pos + 5 <= len && eq_lit?(ptr + pos, "Name>")
              pos += 5
              @pos = pos
              blob_has_name, blob_name = read_leaf_path(strip_prefix, strip_prefix_ptr, strip_prefix_len, close_name_len: 4)
              pos = @pos
              next
            elsif b == 'P'.ord.to_u8 && pos + 11 <= len && eq_lit?(ptr + pos, "Properties>")
              pos += 11
              in_properties = true
              depth = 4
              next
            elsif b == '/'.ord.to_u8 && pos + 6 <= len && eq_lit?(ptr + pos, "/Blob>")
              pos += 6
              if blob_has_name
                objects << ObjectMeta.new(
                  path: blob_name,
                  size: blob_size,
                  last_modified: blob_last_mod,
                  e_tag: blob_etag,
                  version: blob_version,
                )
              end
              in_blob = false
              depth = 2
              next
            elsif b == 'V'.ord.to_u8 && pos + 10 <= len && eq_lit?(ptr + pos, "VersionId>")
              pos += 10
              @pos = pos
              val = read_leaf_string(strip_ws: true, close_name_len: 9)
              pos = @pos
              blob_version = val unless val.empty?
              next
            end
          elsif in_blobs && depth == 2
            if b == 'B'.ord.to_u8 && pos + 5 <= len && eq_lit?(ptr + pos, "Blob>")
              pos += 5
              in_blob = true
              depth = 3
              blob_has_name = false
              blob_name = ""
              blob_size = 0_i64
              blob_last_mod = nil
              blob_etag = nil
              blob_version = nil
              next
            end
          end

          # --- General XML tag dispatch (arbitrary order, attributes, namespaces, unknown/nested tags) ---
          if b == '/'.ord.to_u8
            # Closing tag </...>
            gt = ListXmlScanner.find_gt(ptr, len, pos + 1)
            break if gt < 0
            pos = gt + 1

            if depth == 4 && in_properties
              in_properties = false
            elsif depth == 3 && in_blob
              if blob_has_name
                objects << ObjectMeta.new(
                  path: blob_name,
                  size: blob_size,
                  last_modified: blob_last_mod,
                  e_tag: blob_etag,
                  version: blob_version,
                )
              end
              in_blob = false
            elsif depth == 3 && in_blob_prefix
              in_blob_prefix = false
            elsif depth == 2 && in_blobs
              in_blobs = false
            end
            depth -= 1 if depth > 0
          elsif b == '?'.ord.to_u8
            # Processing instruction <?...?>
            pos = skip_until_two('?'.ord.to_u8, '>'.ord.to_u8, pos + 1)
          elsif b == '!'.ord.to_u8
            if pos + 2 < len && ptr[pos + 1] == '-'.ord.to_u8 && ptr[pos + 2] == '-'.ord.to_u8
              # Comment <!--...-->
              pos = skip_comment(pos + 3)
            elsif pos + 7 < len && eq_lit?(ptr + pos, "![CDATA[")
              pos = skip_cdata(pos + 8)
            else
              gt = ListXmlScanner.find_gt(ptr, len, pos + 1)
              break if gt < 0
              pos = gt + 1
            end
          else
            # Opening tag <Name ...> or <Name/>
            name_start = pos
            p = pos
            colon_pos = -1
            while p < len
              c = ptr[p]
              break if c == '>'.ord.to_u8 || c == '/'.ord.to_u8 || c <= 0x20_u8
              colon_pos = p if c == ':'.ord.to_u8
              p += 1
            end
            if colon_pos >= 0
              name_start = colon_pos + 1
            end
            name_len = p - name_start

            # Advance past attributes to '>' and detect self-closing '/>'
            self_closing = false
            if p < len && ptr[p] == '>'.ord.to_u8
              pos = p + 1
            elsif p + 1 < len && ptr[p] == '/'.ord.to_u8 && ptr[p + 1] == '>'.ord.to_u8
              self_closing = true
              pos = p + 2
            else
              in_quote = 0_u8
              while p < len
                c = ptr[p]
                if in_quote != 0_u8
                  in_quote = 0_u8 if c == in_quote
                elsif c == '"'.ord.to_u8 || c == '\''.ord.to_u8
                  in_quote = c
                elsif c == '>'.ord.to_u8
                  self_closing = (p > 0 && ptr[p - 1] == '/'.ord.to_u8)
                  p += 1
                  break
                end
                p += 1
              end
              pos = p
            end

            next if self_closing
            depth += 1

            if depth == 5 && in_properties
              if name_len == 4 && eq_lit?(ptr + name_start, "Etag")
                @pos = pos
                val = read_leaf_string(strip_ws: true, close_name_len: 4)
                pos = @pos
                blob_etag = val unless val.empty?
                depth -= 1
              elsif name_len == 13 && eq_lit?(ptr + name_start, "Last-Modified")
                @pos = pos
                blob_last_mod = read_leaf_http_time(close_name_len: 13)
                pos = @pos
                depth -= 1
              elsif name_len == 14 && eq_lit?(ptr + name_start, "Content-Length")
                @pos = pos
                blob_size = read_leaf_i64(close_name_len: 14)
                pos = @pos
                depth -= 1
              else
                # Fast-skip unknown leaf property (e.g. <BlobType>BlockBlob</BlobType>)
                lt = ListXmlScanner.find_lt(ptr, len, pos)
                if lt < 0
                  pos = len
                elsif lt + 1 < len && ptr[lt + 1] == '/'.ord.to_u8
                  pos = ListXmlScanner.skip_after_gt(ptr, len, lt + 2)
                  depth -= 1
                else
                  pos = lt
                end
              end
            elsif depth == 4 && in_blob
              if name_len == 4 && eq_lit?(ptr + name_start, "Name")
                @pos = pos
                blob_has_name, blob_name = read_leaf_path(strip_prefix, strip_prefix_ptr, strip_prefix_len, close_name_len: 4)
                pos = @pos
                depth -= 1
              elsif name_len == 10 && eq_lit?(ptr + name_start, "Properties")
                in_properties = true
              elsif name_len == 9 && eq_lit?(ptr + name_start, "VersionId")
                @pos = pos
                val = read_leaf_string(strip_ws: true, close_name_len: 9)
                pos = @pos
                blob_version = val unless val.empty?
                depth -= 1
              end
            elsif depth == 3 && in_blobs
              if name_len == 4 && eq_lit?(ptr + name_start, "Blob")
                in_blob = true
                blob_has_name = false
                blob_name = ""
                blob_size = 0_i64
                blob_last_mod = nil
                blob_etag = nil
                blob_version = nil
              elsif name_len == 10 && eq_lit?(ptr + name_start, "BlobPrefix")
                in_blob_prefix = true
              end
            elsif depth == 4 && in_blob_prefix
              if name_len == 4 && eq_lit?(ptr + name_start, "Name")
                @pos = pos
                has_p, p_val = read_leaf_path(strip_prefix, strip_prefix_ptr, strip_prefix_len, close_name_len: 4)
                pos = @pos
                prefixes << p_val if has_p
                depth -= 1
              end
            elsif depth == 2
              if name_len == 5 && eq_lit?(ptr + name_start, "Blobs")
                in_blobs = true
              elsif name_len == 10 && eq_lit?(ptr + name_start, "NextMarker")
                @pos = pos
                val = read_leaf_string(strip_ws: true, close_name_len: 10)
                pos = @pos
                next_marker = val unless val.empty?
                depth -= 1
              end
            end
          end
        end

        @pos = pos
        ListPage.new(objects: objects, prefixes: prefixes, next_marker: next_marker)
      end

      private def skip_until_two(b1 : UInt8, b2 : UInt8, from : Int32) : Int32
        p = from
        ptr = @ptr
        len = @len
        while p + 1 < len
          if ptr[p] == b1 && ptr[p + 1] == b2
            return p + 2
          end
          p += 1
        end
        len
      end

      private def skip_comment(from : Int32) : Int32
        p = from
        ptr = @ptr
        len = @len
        while p + 2 < len
          if ptr[p] == '-'.ord.to_u8 && ptr[p + 1] == '-'.ord.to_u8 && ptr[p + 2] == '>'.ord.to_u8
            return p + 3
          end
          p += 1
        end
        len
      end

      private def skip_cdata(from : Int32) : Int32
        p = from
        ptr = @ptr
        len = @len
        while p + 2 < len
          if ptr[p] == ']'.ord.to_u8 && ptr[p + 1] == ']'.ord.to_u8 && ptr[p + 2] == '>'.ord.to_u8
            return p + 3
          end
          p += 1
        end
        len
      end

      # Single-pass SWAR fast-path leaf text extraction. Scans to `<` while
      # simultaneously tracking `&` (XML entity) and non-ASCII bytes (`>= 0x80`).
      @[AlwaysInline]
      private def try_fast_leaf_slice(close_name_len : Int32) : {Int32, Int32, Bool, Bool, Bool}
        ptr = @ptr
        len = @len
        start = @pos
        p, saw_amp, is_ascii = ListXmlScanner.scan_leaf_text(ptr, len, start)
        if p + 1 < len && ptr[p + 1] == '/'.ord.to_u8
          expected_gt = p + 2 + close_name_len
          if expected_gt < len && ptr[expected_gt] == '>'.ord.to_u8
            @pos = expected_gt + 1
          else
            @pos = ListXmlScanner.skip_after_gt(ptr, len, p + 2)
          end
          return {start, p - start, saw_amp, is_ascii, true}
        end
        {0, 0, false, true, false}
      end

      private def read_complex_leaf_text : String
        ptr = @ptr
        len = @len
        nested = 0
        String.build(64) do |io|
          while @pos < len
            lt = ListXmlScanner.find_lt(ptr, len, @pos)
            if lt < 0
              append_unescaped(io, ptr + @pos, len - @pos)
              @pos = len
              break
            end
            if lt > @pos
              append_unescaped(io, ptr + @pos, lt - @pos)
            end
            @pos = lt + 1
            break if @pos >= len
            b = ptr[@pos]
            if b == '/'.ord.to_u8
              gt = ListXmlScanner.find_gt(ptr, len, @pos + 1)
              @pos = gt >= 0 ? gt + 1 : len
              if nested == 0
                break
              else
                nested -= 1
              end
            elsif b == '!'.ord.to_u8
              if @pos + 7 < len && eq_lit?(ptr + @pos, "![CDATA[")
                cstart = @pos + 8
                cend = skip_cdata(cstart)
                raw_len = cend >= cstart + 3 ? cend - cstart - 3 : 0
                io.write(Slice.new(ptr + cstart, raw_len)) if raw_len > 0
                @pos = cend
              elsif @pos + 2 < len && ptr[@pos + 1] == '-'.ord.to_u8 && ptr[@pos + 2] == '-'.ord.to_u8
                @pos = skip_comment(@pos + 3)
              else
                gt = ListXmlScanner.find_gt(ptr, len, @pos + 1)
                @pos = gt >= 0 ? gt + 1 : len
              end
            elsif b == '?'.ord.to_u8
              @pos = skip_until_two('?'.ord.to_u8, '>'.ord.to_u8, @pos + 1)
            else
              gt = ListXmlScanner.find_gt(ptr, len, @pos)
              self_closing = gt > @pos && ptr[gt - 1] == '/'.ord.to_u8
              @pos = gt >= 0 ? gt + 1 : len
              nested += 1 unless self_closing
            end
          end
        end
      end

      @[AlwaysInline]
      private def trim_bounds(start : Int32, slen : Int32) : {Int32, Int32}
        ptr = @ptr
        s = start
        e = start + slen
        while s < e && ptr[s] <= 0x20_u8
          s += 1
        end
        while e > s && ptr[e - 1] <= 0x20_u8
          e -= 1
        end
        {s, e - s}
      end

      @[AlwaysInline]
      private def read_leaf_path(strip_prefix : String, strip_prefix_ptr : UInt8*, strip_prefix_len : Int32, close_name_len : Int32) : {Bool, String}
        start, slen, saw_amp, is_ascii, fast = try_fast_leaf_slice(close_name_len)
        if fast
          return {false, ""} if slen == 0
          unless saw_amp
            if strip_prefix_len > 0 && slen >= strip_prefix_len && LibC.memcmp(@ptr + start, strip_prefix_ptr, strip_prefix_len) == 0
              start += strip_prefix_len
              slen -= strip_prefix_len
            end
            return {true, ListXmlScanner.make_string(@ptr + start, slen, is_ascii)}
          end
          raw = unescape_xml_slice(@ptr + start, slen)
          return {false, ""} if raw.empty?
          return {true, AzureObjectStore.strip_store_prefix(raw, strip_prefix)}
        end

        raw = read_complex_leaf_text
        return {false, ""} if raw.empty?
        {true, AzureObjectStore.strip_store_prefix(raw, strip_prefix)}
      end

      @[AlwaysInline]
      private def read_leaf_string(strip_ws : Bool, close_name_len : Int32) : String
        start, slen, saw_amp, is_ascii, fast = try_fast_leaf_slice(close_name_len)
        if fast
          if strip_ws
            start, slen = trim_bounds(start, slen)
          end
          return "" if slen == 0
          unless saw_amp
            return ListXmlScanner.make_string(@ptr + start, slen, is_ascii)
          end
          raw = unescape_xml_slice(@ptr + start, slen)
          return strip_ws ? raw.strip : raw
        end

        raw = read_complex_leaf_text
        strip_ws ? raw.strip : raw
      end

      @[AlwaysInline]
      private def read_leaf_i64(close_name_len : Int32) : Int64
        start, slen, saw_amp, _is_ascii, fast = try_fast_leaf_slice(close_name_len)
        if fast
          start, slen = trim_bounds(start, slen)
          return 0_i64 if slen == 0
          unless saw_amp
            return parse_ascii_i64(@ptr + start, slen) || 0_i64
          end
          return unescape_xml_slice(@ptr + start, slen).strip.to_i64? || 0_i64
        end
        read_complex_leaf_text.strip.to_i64? || 0_i64
      end

      @[AlwaysInline]
      private def read_leaf_http_time(close_name_len : Int32) : Time?
        start, slen, saw_amp, _is_ascii, fast = try_fast_leaf_slice(close_name_len)
        if fast
          start, slen = trim_bounds(start, slen)
          return nil if slen == 0
          unless saw_amp
            return AzureObjectStore.parse_http_time_bytes(@ptr + start, slen)
          end
          return AzureObjectStore.parse_http_time_quietly(unescape_xml_slice(@ptr + start, slen).strip)
        end
        AzureObjectStore.parse_http_time_quietly(read_complex_leaf_text.strip)
      end

      @[AlwaysInline]
      private def parse_ascii_i64(p : UInt8*, n : Int32) : Int64?
        return nil if n <= 0
        i = 0
        neg = false
        if p[0] == '-'.ord.to_u8
          neg = true
          i = 1
          return nil if n == 1
        end
        val = 0_u64
        while i < n
          d = p[i] &- '0'.ord.to_u8
          return nil if d > 9_u8
          val = val &* 10_u64 &+ d.to_u64
          i += 1
        end
        neg ? -val.to_i64! : val.to_i64!
      end

      private def unescape_xml_slice(p : UInt8*, n : Int32) : String
        String.build(n) do |io|
          append_unescaped(io, p, n)
        end
      end

      private def append_unescaped(io : IO, p : UInt8*, n : Int32) : Nil
        i = 0
        while i < n
          amp = LibC.memchr((p + i).as(Void*), '&'.ord, (n - i).to_u64)
          if amp.null?
            io.write(Slice.new(p + i, n - i))
            break
          end
          amp_idx = (amp.as(UInt8*) - p).to_i32
          if amp_idx > i
            io.write(Slice.new(p + i, amp_idx - i))
          end
          semi = LibC.memchr((p + amp_idx + 1).as(Void*), ';'.ord, (n - amp_idx - 1).to_u64)
          if semi.null?
            io.write(Slice.new(p + amp_idx, n - amp_idx))
            break
          end
          semi_idx = (semi.as(UInt8*) - p).to_i32
          ent_ptr = p + amp_idx + 1
          ent_len = semi_idx - amp_idx - 1
          if ent_len == 3 && LibC.memcmp(ent_ptr, "amp".to_unsafe, 3) == 0
            io.write_byte('&'.ord.to_u8)
          elsif ent_len == 2 && LibC.memcmp(ent_ptr, "lt".to_unsafe, 2) == 0
            io.write_byte('<'.ord.to_u8)
          elsif ent_len == 2 && LibC.memcmp(ent_ptr, "gt".to_unsafe, 2) == 0
            io.write_byte('>'.ord.to_u8)
          elsif ent_len == 4 && LibC.memcmp(ent_ptr, "quot".to_unsafe, 4) == 0
            io.write_byte('"'.ord.to_u8)
          elsif ent_len == 4 && LibC.memcmp(ent_ptr, "apos".to_unsafe, 4) == 0
            io.write_byte('\''.ord.to_u8)
          elsif ent_len >= 2 && ent_ptr[0] == '#'.ord.to_u8
            cp = parse_numeric_entity(ent_ptr + 1, ent_len - 1)
            if cp >= 0 && cp <= 0x10FFFF && !(cp >= 0xD800 && cp <= 0xDFFF)
              io << cp.unsafe_chr
            else
              io.write(Slice.new(p + amp_idx, semi_idx - amp_idx + 1))
            end
          else
            io.write(Slice.new(p + amp_idx, semi_idx - amp_idx + 1))
          end
          i = semi_idx + 1
        end
      end

      private def parse_numeric_entity(p : UInt8*, n : Int32) : Int32
        return -1 if n <= 0
        if p[0] == 'x'.ord.to_u8 || p[0] == 'X'.ord.to_u8
          return -1 if n <= 1
          val = 0
          i = 1
          while i < n
            b = p[i]
            d = if b >= '0'.ord.to_u8 && b <= '9'.ord.to_u8
                  (b - '0'.ord.to_u8).to_i32
                elsif b >= 'a'.ord.to_u8 && b <= 'f'.ord.to_u8
                  (b - 'a'.ord.to_u8).to_i32 + 10
                elsif b >= 'A'.ord.to_u8 && b <= 'F'.ord.to_u8
                  (b - 'A'.ord.to_u8).to_i32 + 10
                else
                  return -1
                end
            val = (val << 4) | d
            return -1 if val > 0x10FFFF
            i += 1
          end
          val
        else
          val = 0
          i = 0
          while i < n
            d = p[i] &- '0'.ord.to_u8
            return -1 if d > 9_u8
            val = val * 10 + d.to_i32
            return -1 if val > 0x10FFFF
            i += 1
          end
          val
        end
      end
    end

    # :nodoc:
    protected def self.strip_store_prefix(key : String, prefix_with_slash : String) : String
      if !prefix_with_slash.empty? && key.starts_with?(prefix_with_slash)
        key[prefix_with_slash.size..]
      else
        key
      end
    end

    # :nodoc:
    protected def self.parse_http_time_quietly(str : String) : Time?
      return nil if str.empty?
      parse_http_time_bytes(str.to_unsafe, str.bytesize)
    end

    # :nodoc:
    # Fast inline 29-byte RFC 1123 / IMF-fixdate parser (`Sat, 19 Dec 2026 06:00:00 GMT`).
    # Validates all 29 bytes (including ASCII weekday letters) so callers can
    # safely cache hits without scanning for `<` or `&`.
    @[AlwaysInline]
    protected def self.parse_imf_fixdate_29(ptr : UInt8*) : Time?
      return nil unless ptr[3] == ','.ord.to_u8 && ptr[4] == ' '.ord.to_u8 &&
                        ptr[7] == ' '.ord.to_u8 && ptr[11] == ' '.ord.to_u8 &&
                        ptr[16] == ' '.ord.to_u8 && ptr[19] == ':'.ord.to_u8 &&
                        ptr[22] == ':'.ord.to_u8 && ptr[25] == ' '.ord.to_u8 &&
                        ptr[26] == 'G'.ord.to_u8 && ptr[27] == 'M'.ord.to_u8 && ptr[28] == 'T'.ord.to_u8

      w0 = (ptr[0] | 0x20_u8) &- 'a'.ord.to_u8
      w1 = (ptr[1] | 0x20_u8) &- 'a'.ord.to_u8
      w2 = (ptr[2] | 0x20_u8) &- 'a'.ord.to_u8
      return nil if w0 > 25_u8 || w1 > 25_u8 || w2 > 25_u8

      d0 = ptr[5] &- '0'.ord.to_u8
      d1 = ptr[6] &- '0'.ord.to_u8
      y0 = ptr[12] &- '0'.ord.to_u8
      y1 = ptr[13] &- '0'.ord.to_u8
      y2 = ptr[14] &- '0'.ord.to_u8
      y3 = ptr[15] &- '0'.ord.to_u8
      h0 = ptr[17] &- '0'.ord.to_u8
      h1 = ptr[18] &- '0'.ord.to_u8
      mi0 = ptr[20] &- '0'.ord.to_u8
      mi1 = ptr[21] &- '0'.ord.to_u8
      s0 = ptr[23] &- '0'.ord.to_u8
      s1 = ptr[24] &- '0'.ord.to_u8

      if d0 <= 9_u8 && d1 <= 9_u8 &&
         y0 <= 9_u8 && y1 <= 9_u8 && y2 <= 9_u8 && y3 <= 9_u8 &&
         h0 <= 9_u8 && h1 <= 9_u8 && mi0 <= 9_u8 && mi1 <= 9_u8 &&
         s0 <= 9_u8 && s1 <= 9_u8
        mon_key = (ptr[8].to_u32 << 16) | (ptr[9].to_u32 << 8) | ptr[10].to_u32
        month = case mon_key
                when 0x4A616E_u32 then 1  # Jan
                when 0x466562_u32 then 2  # Feb
                when 0x4D6172_u32 then 3  # Mar
                when 0x417072_u32 then 4  # Apr
                when 0x4D6179_u32 then 5  # May
                when 0x4A756E_u32 then 6  # Jun
                when 0x4A756C_u32 then 7  # Jul
                when 0x417567_u32 then 8  # Aug
                when 0x536570_u32 then 9  # Sep
                when 0x4F6374_u32 then 10 # Oct
                when 0x4E6F76_u32 then 11 # Nov
                when 0x446563_u32 then 12 # Dec
                else                   0
                end

        if month > 0
          year = y0.to_i32 * 1000 + y1.to_i32 * 100 + y2.to_i32 * 10 + y3.to_i32
          day = d0.to_i32 * 10 + d1.to_i32
          hour = h0.to_i32 * 10 + h1.to_i32
          minute = mi0.to_i32 * 10 + mi1.to_i32
          second = s0.to_i32 * 10 + s1.to_i32

          if year >= 1 && day >= 1 && hour <= 23 && minute <= 59 && second <= 59
            max_day = case month
                      when 4, 6, 9, 11 then 30
                      when 2
                        ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)) ? 29 : 28
                      else
                        31
                      end
            if day <= max_day
              y = year - (month <= 2 ? 1 : 0)
              era = y // 400
              yoe = y - era * 400
              doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) // 5 + day - 1
              doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
              days_since_unix = era.to_i64 * 146097_i64 + doe.to_i64 - 719468_i64
              secs = 62_135_596_800_i64 + days_since_unix * 86400_i64 + hour.to_i64 * 3600_i64 + minute.to_i64 * 60_i64 + second.to_i64
              return Time.utc(seconds: secs, nanoseconds: 0)
            end
          end
        end
      end
      nil
    end

    # :nodoc:
    # Fast inline RFC 1123 / IMF-fixdate parser (`Sat, 19 Dec 2026 06:00:00 GMT`).
    # Falls back to `HTTP.parse_time` and `Time.parse_rfc3339` for non-standard dates.
    protected def self.parse_http_time_bytes(ptr : UInt8*, len : Int32) : Time?
      return nil if len == 0
      # IMF-fixdate is always 29 bytes: "DDD, DD MMM YYYY HH:MM:SS GMT"
      if len == 29
        if t = parse_imf_fixdate_29(ptr)
          return t
        end
      end

      str = String.new(Slice.new(ptr, len))
      HTTP.parse_time(str) || begin
        Time.parse_rfc3339(str)
      rescue Time::Format::Error
        nil
      end
    end

    # Creates a new `AzureObjectStore` targeting `container` in `account`.
    #
    # ### Credential Resolution Order
    # 1. Explicit `credentials_provider`
    # 2. `account_key` -> `ENV["AZURE_STORAGE_KEY"]` -> `ENV["AZURE_STORAGE_ACCESS_KEY"]` (`SharedKeyAzureCredentialsProvider`)
    # 3. `sas_token` -> `ENV["AZURE_STORAGE_SAS_TOKEN"]` (`SasAzureCredentialsProvider`)
    # 4. `bearer_token` -> `ENV["AZURE_STORAGE_TOKEN"]` (`BearerAzureCredentialsProvider`)
    # 5. Fallback: `ManagedIdentityAzureCredentialsProvider` (Azure IMDS)
    #
    # ### Endpoint & TLS
    # Defaults to `https://<account>.blob.core.windows.net`. Pass `endpoint:`
    # for sovereign clouds, private proxies, or local Azurite
    # (`http://127.0.0.1:10000/devstoreaccount1`). Pass `use_tls:` to force
    # HTTPS/HTTP, `tls_context:` for a custom `OpenSSL::SSL::Context::Client`,
    # or `ca_certificates_path:` pointing to a CA file or CA directory.
    #
    # Raises `ArgumentError` if `account` or `container` is empty, or if retry
    # or multipart limits are invalid.
    #
    # ```
    # store = ObjectStore::AzureObjectStore.new(
    #   account: "myaccount",
    #   container: "analytics",
    #   prefix: "warehouse",
    #   account_key: ENV["AZURE_STORAGE_KEY"],
    #   max_retries: 5,
    # )
    # ```
    def initialize(
      @account : String,
      @container : String,
      prefix : String = "",
      account_key : String? = nil,
      sas_token : String? = nil,
      bearer_token : String? = nil,
      endpoint : String? = nil,
      credentials_provider : AzureCredentialsProvider? = nil,
      connect_timeout : Time::Span = DEFAULT_CONNECT_TIMEOUT,
      read_timeout : Time::Span = DEFAULT_READ_TIMEOUT,
      write_timeout : Time::Span = DEFAULT_WRITE_TIMEOUT,
      max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
      @max_retries : Int32 = DEFAULT_MAX_RETRIES,
      @base_backoff_ms : Int32 = DEFAULT_BASE_BACKOFF_MS,
      @multipart_threshold : Int64 = DEFAULT_MULTIPART_THRESHOLD,
      @multipart_block_size : Int64 = DEFAULT_MULTIPART_BLOCK_SIZE,
      @multipart_concurrency : Int32 = DEFAULT_MULTIPART_CONCURRENCY,
      use_tls : Bool? = nil,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
      ca_certificates_path : String? = nil,
      @range_chunk_size : Int32 = RangeReadIO::DEFAULT_CHUNK_SIZE,
      @range_max_cached_chunks : Int32 = RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS,
    )
      raise ArgumentError.new("account must not be empty") if @account.empty?
      raise ArgumentError.new("container must not be empty") if @container.empty?
      raise ArgumentError.new("max_retries must be non-negative") if @max_retries < 0
      raise ArgumentError.new("multipart_threshold must be positive") if @multipart_threshold <= 0_i64
      raise ArgumentError.new("multipart_block_size must be positive and <= #{Int32::MAX}") if @multipart_block_size <= 0_i64 || @multipart_block_size > Int32::MAX.to_i64
      raise ArgumentError.new("multipart_concurrency must be positive") if @multipart_concurrency <= 0

      @prefix = prefix.strip('/')
      @prefix_with_slash = @prefix.empty? ? "" : "#{@prefix}/"

      @credentials_provider = resolve_credentials(
        credentials_provider: credentials_provider,
        account_key: account_key,
        sas_token: sas_token,
        bearer_token: bearer_token,
      )

      resolved_endpoint = endpoint || "https://#{@account}.blob.core.windows.net"
      parsed = URI.parse(resolved_endpoint)
      inferred_scheme = parsed.scheme || "https"
      scheme = case use_tls
               when true  then "https"
               when false then "http"
               else            inferred_scheme
               end
      host = parsed.host || raise Error.new("Invalid Azure endpoint URI: #{resolved_endpoint.inspect}")
      @base_uri = URI.new(scheme: scheme, host: host, port: parsed.port)
      @base_path = parsed.path.rstrip('/')
      @container_resource = "#{@base_path}/#{URI.encode_path_segment(@container)}"
      @endpoint = "#{@base_uri}#{@base_path}"
      @use_tls = @base_uri.scheme == "https"

      default_port = @use_tls ? 443 : 80
      port = @base_uri.port
      @host_header = (port && port != default_port) ? "#{host}:#{port}" : host

      tls_param : Bool | OpenSSL::SSL::Context::Client = if @use_tls
        ctx = tls_context || OpenSSL::SSL::Context::Client.new
        if ca_path = ca_certificates_path
          if File.directory?(ca_path)
            ctx.ca_certificates_path = ca_path
          else
            ctx.ca_certificates = ca_path
          end
        end
        ctx
      else
        false
      end

      @connection_pool = AzureConnectionPool.new(
        host: host,
        port: port,
        tls: tls_param,
        connect_timeout: connect_timeout,
        read_timeout: read_timeout,
        write_timeout: write_timeout,
        max_pool_size: max_pool_size,
        max_active_connections: max_active_connections,
        idle_timeout: DEFAULT_IDLE_TIMEOUT,
      )
    end

    # Closes the underlying `AzureConnectionPool` and all idle keep-alive sockets.
    def close : Nil
      @connection_pool.close
    end

    # Yields a seekable read-only `RangeReadIO` for `path` and ensures it is
    # closed when the block exits.
    #
    # ```
    # store.open_read("data/table.parquet") do |io|
    #   io.seek(-8, IO::Seek::End)
    #   magic = Bytes.new(8)
    #   io.read_fully(magic)
    # end
    # ```
    def open_read(path : String, &)
      io = open_read_io(path)
      begin
        yield io
      ensure
        io.close
      end
    end

    # Returns a seekable read-only `RangeReadIO` backed by `#head_size` and
    # `#get_range`, configured with `#range_chunk_size` and
    # `#range_max_cached_chunks`. The caller is responsible for closing the `IO`.
    def open_read_io(path : String) : IO
      RangeReadIO.new(
        self,
        path,
        chunk_size: @range_chunk_size,
        max_cached_chunks: @range_max_cached_chunks,
      )
    end

    # Starts a streaming Block Blob multipart upload (`AzureBlockBlobUpload`)
    # implementing `ObjectStore::MultipartUpload`.
    #
    # ```
    # upload = store.put_multipart("exports/archive.bin")
    # begin
    #   upload.put_part(chunk1)
    #   upload.put_part(chunk2)
    #   upload.complete
    # rescue ex
    #   upload.abort
    #   raise ex
    # end
    # ```
    def put_multipart(path : String) : MultipartUpload
      AzureBlockBlobUpload.new(
        store: self,
        path: path,
        block_size: @multipart_block_size.to_i32,
        concurrency: @multipart_concurrency,
      )
    end

    # Yields a write-only `AzureWriteIO` for streaming uploads to `path`.
    #
    # Performs a single BlockBlob `PUT` when total written bytes stay below
    # `#multipart_threshold` and transparently spills to staged Block Blob
    # multipart upload once `#multipart_threshold` is reached. Automatically
    # closes on normal return or aborts if the block raises.
    #
    # ```
    # store.open_write("exports/report.csv") do |io|
    #   io.puts "id,name"
    #   io.puts "1,alice"
    # end
    # ```
    def open_write(path : String, &) : Nil
      writer = AzureWriteIO.new(
        store: self,
        path: path,
        block_size: @multipart_block_size.to_i32,
        single_put_threshold: @multipart_threshold,
        concurrency: @multipart_concurrency,
      )
      begin
        yield writer
        writer.close
      rescue ex
        begin
          writer.abort unless writer.aborted?
        rescue
        end
        raise ex
      end
    end

    # Downloads the complete contents of the blob at `path`.
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404 or `ObjectStore::Error`
    # on other failures.
    def get(path : String) : Bytes
      resource = blob_resource(path)
      execute_signed("GET", resource) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          if resp.status_code == 404
            raise NotFoundError.new("AzureObjectStore GET #{path.inspect} failed (404): #{body}")
          end
          raise Error.new("AzureObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        read_body_bytes(resp)
      end
    end

    # Downloads the blob at `path`, returning `nil` if it does not exist (HTTP 404).
    def get_if_exists(path : String) : Bytes?
      resource = blob_resource(path)
      execute_signed("GET", resource) do |resp|
        if resp.status_code == 404
          drain_response_body_quietly(resp)
          nil
        elsif resp.success?
          read_body_bytes(resp)
        else
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Downloads the blob at `path` with conditional HTTP preconditions from `options`.
    #
    # Sends `If-Match` and/or `If-None-Match` headers. Raises:
    # - `ObjectStore::NotModifiedError` on HTTP 304 (`If-None-Match` matched)
    # - `ObjectStore::PreconditionFailedError` on HTTP 412 (`If-Match` failed)
    # - `ObjectStore::NotFoundError` on HTTP 404
    #
    # ```
    # opts = ObjectStore::GetOptions.new(if_none_match: cached_etag)
    # data = store.get_opts("config/app.json", opts)
    # ```
    def get_opts(path : String, options : GetOptions) : Bytes
      resource = blob_resource(path)
      headers = HTTP::Headers.new
      if im = options.if_match
        headers["If-Match"] = im
      end
      if inm = options.if_none_match
        headers["If-None-Match"] = inm
      end

      execute_signed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 200..299
          read_body_bytes(resp)
        when 304
          drain_response_body_quietly(resp)
          raise NotModifiedError.new("AzureObjectStore GET #{path.inspect} not modified (304)")
        when 412
          body = read_body_string(resp)
          raise PreconditionFailedError.new("AzureObjectStore GET #{path.inspect} precondition failed (412): #{body}")
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("AzureObjectStore GET #{path.inspect} failed (404): #{body}")
        else
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Reads up to `length` bytes starting at `offset` using `x-ms-range: bytes=start-end`.
    #
    # Returns `Bytes.empty` if `length <= 0` or if Azure responds with HTTP 416
    # (range not satisfiable). Negative `offset` values are clamped to `0`.
    # Raises `ObjectStore::NotFoundError` on HTTP 404.
    #
    # ```
    # header = store.get_range("data/file.bin", offset: 0_i64, length: 64_i64)
    # ```
    def get_range(path : String, offset : Int64, length : Int64) : Bytes
      return Bytes.empty if length <= 0_i64
      start = offset < 0_i64 ? 0_i64 : offset
      end_byte = (length - 1_i64 > Int64::MAX - start) ? Int64::MAX : (start + length - 1_i64)

      resource = blob_resource(path)
      headers = HTTP::Headers.new
      headers["x-ms-range"] = "bytes=#{start}-#{end_byte}"

      execute_signed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 206
          read_body_bytes(resp)
        when 200
          data = read_body_bytes(resp)
          if start >= data.size.to_i64
            Bytes.empty
          else
            actual_len = Math.min(Math.min(length, data.size.to_i64 - start), Int32::MAX.to_i64).to_i32
            result = Bytes.new(actual_len)
            data[start.to_i32, actual_len].copy_to(result)
            result
          end
        when 416
          drain_response_body_quietly(resp)
          Bytes.empty
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("AzureObjectStore range GET #{path.inspect} failed (404): #{body}")
        else
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore range GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Fetches metadata (`ObjectMeta`) for `path` via `HEAD`, parsing
    # `Content-Length`, `Last-Modified`, `ETag`, and `x-ms-version-id`.
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404.
    def head(path : String) : ObjectMeta
      resource = blob_resource(path)
      execute_signed("HEAD", resource) do |resp|
        unless resp.success?
          if resp.status_code == 404
            raise NotFoundError.new("AzureObjectStore HEAD #{path.inspect} failed (404)")
          end
          raise Error.new("AzureObjectStore HEAD #{path.inspect} failed (#{resp.status_code})")
        end
        size = resp.headers["Content-Length"]?.try(&.to_i64?) ||
               raise Error.new("AzureObjectStore HEAD #{path.inspect} missing Content-Length header")
        last_mod = resp.headers["Last-Modified"]?.try { |lm| AzureObjectStore.parse_http_time_quietly(lm) }
        etag = resp.headers["ETag"]?
        version = resp.headers["x-ms-version-id"]?
        ObjectMeta.new(
          path: path.lstrip('/'),
          size: size,
          last_modified: last_mod,
          e_tag: etag,
          version: version,
        )
      end
    end

    # Returns the byte length of the blob at `path` via `#head`.
    def head_size(path : String) : Int64
      head(path).size
    end

    # Returns `true` if a blob exists at `path`, or `false` on HTTP 404.
    def exists?(path : String) : Bool
      resource = blob_resource(path)
      execute_signed("HEAD", resource) do |resp|
        if resp.status_code == 404
          false
        elsif resp.success?
          true
        else
          raise Error.new("AzureObjectStore exists? #{path.inspect} failed (#{resp.status_code})")
        end
      end
    end

    # Writes `data` to `path`, overwriting any existing blob.
    #
    # Uses a single BlockBlob `PUT` for payloads smaller than
    # `#multipart_threshold` (or empty payloads) and automatically switches to
    # staged Block Blob upload (`AzureBlockBlobUpload`) for larger payloads.
    def put(path : String, data : Bytes) : Nil
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_via_block_blob(path, data)
      else
        put_single_blob(path, data)
      end
    end

    # Atomically creates `path` with `data` only if it does not already exist
    # (`If-None-Match: *`).
    #
    # Returns `true` if the blob was created, or `false` if it already existed.
    def put_if_absent(path : String, data : Bytes) : Bool
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        begin
          put_via_block_blob(path, data, if_none_match: "*")
          true
        rescue PreconditionFailedError
          false
        end
      else
        begin
          put_single_blob(path, data, if_none_match: "*")
          true
        rescue PreconditionFailedError
          false
        end
      end
    end

    # Writes `data` to `path` with the specified `PutMode` and returns the
    # resulting `ObjectMeta` (including server `ETag`, `Last-Modified`, and
    # optional `x-ms-version-id`).
    #
    # - `PutMode::Overwrite` — unconditional write.
    # - `PutMode::Create` — sends `If-None-Match: *`; raises `PreconditionFailedError` if the blob exists.
    # - `PutMode.update(etag)` — sends `If-Match: <etag>`; raises `PreconditionFailedError` on ETag mismatch or missing blob.
    #
    # ```
    # meta = store.put_opts("state.json", %({"v":1}).to_slice, mode: ObjectStore::PutMode::Create)
    # store.put_opts("state.json", %({"v":2}).to_slice, mode: ObjectStore::PutMode.update(meta.e_tag.not_nil!))
    # ```
    def put_opts(path : String, data : Bytes, mode : PutMode = PutMode::Overwrite) : ObjectMeta
      if_none_match : String? = nil
      if_match : String? = nil

      case mode.kind
      when .overwrite?
        # No conditional headers
      when .create?
        if_none_match = "*"
      when .update?
        if_match = mode.e_tag.not_nil!
      else
        raise ArgumentError.new("Unsupported PutMode: #{mode.kind}")
      end

      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_via_block_blob(path, data, if_none_match: if_none_match, if_match: if_match)
      else
        put_single_blob_meta(path, data, if_none_match: if_none_match, if_match: if_match)
      end
    end

    # Lists all blob keys under `prefix` (relative to `#prefix`), automatically
    # following Azure `NextMarker` pagination and returning keys in sorted order.
    #
    # When `max_results` is given, it is passed as Azure's `maxresults` page-size
    # parameter per request (must be positive; raises `ArgumentError` if `<= 0`).
    def list(prefix : String = "", max_results : Int32? = nil) : Array(String)
      if mr = max_results
        raise ArgumentError.new("max_results must be positive") if mr <= 0
      end

      full_prefix = full_list_prefix(prefix)
      keys = [] of String
      marker : String? = nil

      loop do
        query = String.build do |io|
          io << "restype=container&comp=list"
          unless full_prefix.empty?
            io << "&prefix="
            URI.encode_www_form(full_prefix, io, space_to_plus: false)
          end
          if mr = max_results
            io << "&maxresults=" << mr
          end
          if m = marker
            io << "&marker="
            URI.encode_www_form(m, io, space_to_plus: false)
          end
        end
        resource = "#{@container_resource}?#{query}"

        xml_body = execute_signed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("AzureObjectStore LIST #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        page = AzureObjectStore.parse_list_xml(xml_body, strip_prefix: @prefix_with_slash)
        page.objects.each { |obj| keys << obj.path }
        marker = page.next_marker
        break unless marker && !marker.empty?
      end

      keys.sort!
    end

    # Lists blobs and virtual directory prefixes under `prefix` using `/` as the
    # delimiter (`delimiter=%2F`), paginating through all markers and returning
    # sorted `objects` and sorted deduplicated `common_prefixes` in a `ListResult`.
    def list_with_delimiter(prefix : String = "") : ListResult
      full_prefix = full_list_prefix(prefix)
      objects = [] of ObjectMeta
      common_prefixes = Set(String).new
      marker : String? = nil

      loop do
        query = String.build do |io|
          io << "restype=container&comp=list"
          unless full_prefix.empty?
            io << "&prefix="
            URI.encode_www_form(full_prefix, io, space_to_plus: false)
          end
          io << "&delimiter=%2F"
          if m = marker
            io << "&marker="
            URI.encode_www_form(m, io, space_to_plus: false)
          end
        end
        resource = "#{@container_resource}?#{query}"

        xml_body = execute_signed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("AzureObjectStore LIST #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        page = AzureObjectStore.parse_list_xml(xml_body, strip_prefix: @prefix_with_slash)
        objects.concat(page.objects)
        page.prefixes.each { |p| common_prefixes << p }
        marker = page.next_marker
        break unless marker && !marker.empty?
      end

      objects.sort_by!(&.path)
      ListResult.new(objects: objects, common_prefixes: common_prefixes.to_a.sort!)
    end

    # Deletes the blob at `path`. Succeeds idempotently if the blob does not
    # exist (HTTP 404).
    def delete(path : String) : Nil
      resource = blob_resource(path)
      execute_signed("DELETE", resource) do |resp|
        unless resp.success? || resp.status_code == 404
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore DELETE #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    # Deletes all blobs in `paths` concurrently using up to
    # `DEFAULT_DELETE_CONCURRENCY` (`16`) worker fibers, returning `paths.size`.
    #
    # Cancels remaining work and re-raises the first error if any deletion fails.
    def delete_many(paths : Array(String)) : Int32
      return 0 if paths.empty?
      if paths.size == 1
        delete(paths[0])
        return 1
      end

      worker_count = Math.min(DEFAULT_DELETE_CONCURRENCY, paths.size)
      next_idx = Atomic(Int32).new(0)
      cancelled = Atomic(Bool).new(false)
      error_mutex = Sync::Mutex.new
      first_error : Exception? = nil

      WaitGroup.wait do |wg|
        worker_count.times do
          wg.spawn do
            begin
              loop do
                break if cancelled.get
                idx = next_idx.add(1)
                break if idx >= paths.size
                delete(paths[idx])
              end
            rescue ex
              cancelled.set(true)
              error_mutex.synchronize { first_error ||= ex }
            end
          end
        end
      end

      if err = first_error
        raise err
      end
      paths.size
    end

    # Server-side Azure Blob copy via `PUT /{container}/{to}` with `x-ms-copy-source`.
    #
    # If Azure initiates an asynchronous copy (`x-ms-copy-status: pending`),
    # polls `HEAD` with exponential backoff until `success` (up to
    # `DEFAULT_COPY_POLL_TIMEOUT`). Raises `ObjectStore::NotFoundError` if
    # `from` does not exist.
    def copy(from : String, to : String) : Nil
      copy_blob(from, to, if_none_match: nil)
    end

    # Server-side Azure Blob copy that fails with `ObjectStore::PreconditionFailedError`
    # if a blob already exists at `to` (`If-None-Match: *`).
    def copy_if_not_exists(from : String, to : String) : Nil
      copy_blob(from, to, if_none_match: "*")
    end

    # Moves `from` to `to` via server-side `#copy` followed by `#delete`.
    #
    # If `from == to`, verifies the source blob exists via `#head_size` and
    # returns without modifying it.
    def rename(from : String, to : String) : Nil
      if from == to
        head_size(from)
        return
      end
      copy(from, to)
      delete(from)
    end

    # --- Protected Block Blob primitives (used by `AzureBlockBlobUpload` & `AzureWriteIO`) ---

    # :nodoc:
    protected def put_single_blob(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : Nil
      put_single_blob_meta(
        path,
        data,
        content_type: content_type,
        if_none_match: if_none_match,
        if_match: if_match,
      )
      nil
    end

    # :nodoc:
    protected def put_single_blob_meta(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : ObjectMeta
      resource = blob_resource(path)
      headers = HTTP::Headers.new
      headers["x-ms-blob-type"] = "BlockBlob"
      headers["Content-Type"] = content_type
      headers["If-None-Match"] = if_none_match if if_none_match
      headers["If-Match"] = if_match if if_match

      execute_signed("PUT", resource, headers: headers, body: data) do |resp|
        if (if_none_match || if_match) && (resp.status_code == 412 || resp.status_code == 409 || resp.status_code == 404)
          body = read_body_string(resp)
          raise PreconditionFailedError.new("AzureObjectStore PUT #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore PUT #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        etag = resp.headers["ETag"]?
        last_mod = resp.headers["Last-Modified"]?.try { |lm| AzureObjectStore.parse_http_time_quietly(lm) }
        version = resp.headers["x-ms-version-id"]?
        ObjectMeta.new(
          path: path.lstrip('/'),
          size: data.size.to_i64,
          last_modified: last_mod,
          e_tag: etag,
          version: version,
        )
      end
    end

    # :nodoc:
    protected def stage_block(path : String, block_id : String, data : Bytes) : Nil
      encoded_id = URI.encode_www_form(block_id, space_to_plus: false)
      resource = "#{blob_resource(path)}?comp=block&blockid=#{encoded_id}"

      execute_signed("PUT", resource, body: data) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore PutBlock #{path.inspect} block=#{block_id} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    # :nodoc:
    protected def commit_block_list(
      path : String,
      block_ids : Array(String),
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
      size : Int64 = 0_i64,
    ) : ObjectMeta
      resource = "#{blob_resource(path)}?comp=blocklist"

      xml_payload = build_block_list_xml(block_ids).to_slice
      headers = HTTP::Headers.new
      headers["Content-Type"] = "application/xml"
      headers["x-ms-blob-content-type"] = content_type
      headers["If-None-Match"] = if_none_match if if_none_match
      headers["If-Match"] = if_match if if_match

      execute_signed("PUT", resource, headers: headers, body: xml_payload) do |resp|
        if (if_none_match || if_match) && (resp.status_code == 412 || resp.status_code == 409)
          body = read_body_string(resp)
          raise PreconditionFailedError.new("AzureObjectStore PutBlockList #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        if if_match && resp.status_code == 404
          body = read_body_string(resp)
          raise PreconditionFailedError.new("AzureObjectStore PutBlockList #{path.inspect} precondition failed (404): #{body}")
        end
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore PutBlockList #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        etag = resp.headers["ETag"]?
        last_mod = resp.headers["Last-Modified"]?.try { |lm| AzureObjectStore.parse_http_time_quietly(lm) }
        version = resp.headers["x-ms-version-id"]?
        ObjectMeta.new(
          path: path.lstrip('/'),
          size: size,
          last_modified: last_mod,
          e_tag: etag,
          version: version,
        )
      end
    end

    private def put_via_block_blob(
      path : String,
      data : Bytes,
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : ObjectMeta
      upload = AzureBlockBlobUpload.new(
        store: self,
        path: path,
        block_size: @multipart_block_size.to_i32,
        concurrency: @multipart_concurrency,
        if_none_match: if_none_match,
        if_match: if_match,
      )
      begin
        upload.put_part(data)
        upload.complete
        upload.committed_meta.not_nil!
      rescue ex
        upload.abort unless upload.closed?
        raise ex
      end
    end

    private def copy_blob(from : String, to : String, if_none_match : String?) : Nil
      resource = blob_resource(to)
      source_url = "#{@base_uri}#{blob_resource(from)}"
      if sas = @credentials_provider.as?(SasAzureCredentialsProvider)
        source_url = "#{source_url}?#{sas.sas_token}"
      end
      headers = HTTP::Headers.new
      headers["x-ms-copy-source"] = source_url
      headers["If-None-Match"] = if_none_match if if_none_match

      copy_status = execute_signed("PUT", resource, headers: headers, body: Bytes.empty) do |resp|
        if if_none_match && (resp.status_code == 412 || resp.status_code == 409)
          body = read_body_string(resp)
          raise PreconditionFailedError.new("AzureObjectStore copy #{from.inspect} -> #{to.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        if resp.status_code == 404
          body = read_body_string(resp)
          raise NotFoundError.new("AzureObjectStore copy source #{from.inspect} not found (404): #{body}")
        end
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore copy #{from.inspect} -> #{to.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        status = resp.headers["x-ms-copy-status"]?.try(&.downcase)
        if status == "failed" || status == "aborted"
          desc = resp.headers["x-ms-copy-status-description"]?
          raise Error.new("AzureObjectStore copy #{from.inspect} -> #{to.inspect} #{status}#{desc ? ": #{desc}" : ""}")
        end
        status
      end

      return unless copy_status == "pending"

      deadline = Time.instant + DEFAULT_COPY_POLL_TIMEOUT
      poll_interval = Math.min(Math.max(@base_backoff_ms, 10), 50).milliseconds

      loop do
        if Time.instant >= deadline
          raise Error.new("AzureObjectStore copy #{from.inspect} -> #{to.inspect} timed out while pending")
        end

        sleep(poll_interval)
        poll_interval = Math.min(poll_interval * 2, 1.second)

        status = execute_signed("HEAD", resource) do |resp|
          unless resp.success?
            raise Error.new("AzureObjectStore copy status poll #{to.inspect} failed (#{resp.status_code})")
          end
          st = resp.headers["x-ms-copy-status"]?.try(&.downcase)
          if st == "failed" || st == "aborted"
            desc = resp.headers["x-ms-copy-status-description"]?
            raise Error.new("AzureObjectStore copy #{from.inspect} -> #{to.inspect} #{st}#{desc ? ": #{desc}" : ""}")
          end
          st
        end

        break if status == "success" || status.nil?
      end
    end

    private def resolve_credentials(
      credentials_provider : AzureCredentialsProvider?,
      account_key : String?,
      sas_token : String?,
      bearer_token : String?,
    ) : AzureCredentialsProvider
      return credentials_provider if credentials_provider

      key = account_key || ENV["AZURE_STORAGE_KEY"]? || ENV["AZURE_STORAGE_ACCESS_KEY"]?
      if key && !key.empty?
        return SharedKeyAzureCredentialsProvider.new(@account, key)
      end

      sas = sas_token || ENV["AZURE_STORAGE_SAS_TOKEN"]?
      if sas && !sas.empty?
        return SasAzureCredentialsProvider.new(sas)
      end

      tok = bearer_token || ENV["AZURE_STORAGE_TOKEN"]?
      if tok && !tok.empty?
        return BearerAzureCredentialsProvider.new(tok)
      end

      ManagedIdentityAzureCredentialsProvider.new
    end

    private def full_key(path : String) : String
      clean = path.lstrip('/')
      @prefix_with_slash.empty? ? clean : "#{@prefix_with_slash}#{clean}"
    end

    private def full_list_prefix(prefix : String) : String
      clean = prefix.lstrip('/')
      @prefix_with_slash.empty? ? clean : "#{@prefix_with_slash}#{clean}"
    end

    private def container_resource : String
      @container_resource
    end

    private def blob_resource(path : String) : String
      encoded = AzureObjectStore.encode_blob_path(full_key(path))
      "#{@container_resource}/#{encoded}"
    end

    private def build_block_list_xml(block_ids : Array(String)) : String
      String.build do |io|
        io << %(<?xml version="1.0" encoding="utf-8"?><BlockList>)
        block_ids.each do |id|
          io << "<Latest>" << id << "</Latest>"
        end
        io << "</BlockList>"
      end
    end

    private def execute_signed(
      method : String,
      resource : String,
      headers : HTTP::Headers? = nil,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      attempt = 0
      retried_auth = false

      loop do
        req_headers = headers ? headers.dup : HTTP::Headers.new
        req_headers["Host"] = @host_header
        req_body = if b = body
                     req_headers["Content-Length"] = b.size.to_s
                     IO::Memory.new(b, writable: false)
                   else
                     nil
                   end

        request = HTTP::Request.new(method, resource, req_headers, req_body)
        @credentials_provider.apply_auth(request, @account)

        retry_after : Time::Span? = nil
        should_retry = false
        should_retry_auth = false
        user_error : ObjectStore::Error? = nil

        begin
          result = HttpTransport.exec_pooled(@connection_pool, request) do |resp|
            if resp.status_code == 401 && !retried_auth
              should_retry_auth = true
              nil
            elsif attempt < @max_retries && retryable_status?(resp.status_code)
              retry_after = parse_retry_after(resp.headers["Retry-After"]?)
              should_retry = true
              nil
            else
              begin
                yield resp
              rescue ex : ObjectStore::Error
                user_error = ex
                nil
              end
            end
          end

          if err = user_error
            raise err
          end

          if should_retry_auth
            retried_auth = true
            @credentials_provider.invalidate
            next
          end

          if should_retry
            sleep_backoff(attempt, retry_after)
            attempt += 1
            next
          end

          return result.as(T)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error | OpenSSL::SSL::Error
          raise ex if @connection_pool.closed?
          if attempt < @max_retries
            sleep_backoff(attempt, nil)
            attempt += 1
            next
          end
          raise ex
        end
      end
    end

    private def read_body_string(resp : HTTP::Client::Response) : String
      HttpTransport.read_body_string(resp)
    end

    private def read_body_bytes(resp : HTTP::Client::Response) : Bytes
      HttpTransport.read_body_bytes(resp)
    end

    private def drain_response_body_quietly(resp : HTTP::Client::Response) : Bool
      HttpTransport.drain_body_quietly(resp)
    end

    private def retryable_status?(status_code : Int32) : Bool
      HttpTransport.retryable_status?(status_code)
    end

    private def parse_retry_after(header : String?) : Time::Span?
      HttpTransport.parse_retry_after(header, max_backoff_ms: DEFAULT_MAX_BACKOFF_MS)
    end

    private def sleep_backoff(attempt : Int32, retry_after : Time::Span?) : Nil
      return if retry_after.nil? && @base_backoff_ms <= 0
      HttpTransport.sleep_backoff(
        attempt,
        base_backoff_ms: @base_backoff_ms.to_i64,
        max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
        retry_after: retry_after,
      )
    end
  end

  # Convenience alias for `AzureObjectStore`.
  #
  # ```
  # store = ObjectStore::Azure.from_uri("az://my-container/prefix")
  # ```
  alias Azure = AzureObjectStore
end
