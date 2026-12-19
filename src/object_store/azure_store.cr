require "base64"
require "http/client"
require "openssl"
require "uri"
require "xml"
require "object-store"
require "./azure/shared_key"
require "./azure/credentials"
require "./azure/connection_pool"
require "./azure/multipart"

module ObjectStore
  # Standalone, pure-Crystal Azure Blob Storage `ObjectStore` implementation with:
  # - Pluggable authentication (`SharedKeyAzureCredentialsProvider`,
  #   `SasAzureCredentialsProvider`, `BearerAzureCredentialsProvider`,
  #   `ManagedIdentityAzureCredentialsProvider`, `AnonymousAzureCredentialsProvider`)
  # - Streaming `RangeReadIO` for `open_read` / `open_read_io`
  # - Range reads via `x-ms-range: bytes=start-end`
  # - Atomic conditional reads (`get_opts` 304/412) and writes (`put_if_absent`,
  #   `put_opts` with `If-None-Match: *` / `If-Match` mapping 409/412 to
  #   `PreconditionFailedError`)
  # - Paginated XML `list` and `list_with_delimiter` (`EnumerationResults`)
  # - Server-side `copy` (`x-ms-copy-source`), `copy_if_not_exists`, and `rename`
  # - Streaming Block Blob uploads (`comp=block` + `comp=blocklist` XML commit +
  #   clean abort) via `put_multipart` and `open_write`
  # - Pooled keep-alive `HTTP::Client` connections with timeouts & exponential
  #   backoff + jitter retries on 408/429/5xx and transient network errors
  class AzureObjectStore
    include ObjectStore

    DEFAULT_CONNECT_TIMEOUT        = 10.seconds
    DEFAULT_READ_TIMEOUT           = 60.seconds
    DEFAULT_WRITE_TIMEOUT          = 60.seconds
    DEFAULT_MAX_POOL_SIZE          =         32
    DEFAULT_MAX_ACTIVE_CONNECTIONS =         64
    DEFAULT_MAX_RETRIES            =          4
    DEFAULT_BASE_BACKOFF_MS        =        100
    DEFAULT_MAX_BACKOFF_MS         = 30_000_i64
    DEFAULT_MULTIPART_THRESHOLD    = 16_i64 * 1024 * 1024 # 16 MiB
    DEFAULT_MULTIPART_BLOCK_SIZE   = 8_i64 * 1024 * 1024  # 8 MiB
    DEFAULT_MULTIPART_CONCURRENCY  =  4
    DEFAULT_DELETE_CONCURRENCY     = 16

    RETRIABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}
    HEX_DIGITS             = "0123456789ABCDEF"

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
      getter objects : Array(ObjectMeta)
      getter prefixes : Array(String)
      getter next_marker : String?

      def initialize(
        @objects : Array(ObjectMeta),
        @prefixes : Array(String),
        @next_marker : String?,
      )
      end
    end

    getter account : String
    getter container : String
    getter prefix : String
    getter endpoint : String
    getter credentials_provider : AzureCredentialsProvider
    getter connection_pool : AzureConnectionPool
    getter max_retries : Int32
    getter base_backoff_ms : Int32
    getter multipart_threshold : Int64
    getter multipart_block_size : Int64
    getter multipart_concurrency : Int32
    getter? use_tls : Bool
    getter range_chunk_size : Int32
    getter range_max_cached_chunks : Int32

    @base_uri : URI
    @host_header : String
    @base_path : String
    @prefix_with_slash : String

    # Parses `az://container[/prefix]` or
    # `abfs[s]://container@account[.dfs.core.windows.net][/prefix]` URIs.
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

      prefix = parsed.path.strip('/')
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

    # Parses an Azure Blob Storage XML `EnumerationResults` response into `ListPage`.
    def self.parse_list_xml(xml_body : String, strip_prefix : String = "") : ListPage
      objects = [] of ObjectMeta
      prefixes = [] of String
      next_marker : String? = nil

      doc = XML.parse(xml_body)
      root = doc.first_element_child
      return ListPage.new(objects, prefixes, nil) unless root

      root.children.each do |child|
        next unless child.element?
        case child.name
        when "NextMarker"
          txt = child.content.strip
          next_marker = txt unless txt.empty?
        when "Blobs"
          child.children.each do |entry|
            next unless entry.element?
            case entry.name
            when "Blob"
              name = ""
              size = 0_i64
              last_mod : Time? = nil
              etag : String? = nil
              version : String? = nil

              entry.children.each do |field|
                next unless field.element?
                case field.name
                when "Name"
                  name = field.content
                when "VersionId"
                  v = field.content.strip
                  version = v unless v.empty?
                when "Properties"
                  field.children.each do |prop|
                    next unless prop.element?
                    case prop.name
                    when "Content-Length"
                      size = prop.content.strip.to_i64? || 0_i64
                    when "Last-Modified"
                      last_mod = parse_http_time_quietly(prop.content.strip)
                    when "Etag"
                      e = prop.content.strip
                      etag = e unless e.empty?
                    end
                  end
                end
              end

              unless name.empty?
                objects << ObjectMeta.new(
                  path: strip_store_prefix(name, strip_prefix),
                  size: size,
                  last_modified: last_mod,
                  e_tag: etag,
                  version: version,
                )
              end
            when "BlobPrefix"
              entry.children.each do |field|
                if field.element? && field.name == "Name"
                  p = field.content
                  prefixes << strip_store_prefix(p, strip_prefix) unless p.empty?
                end
              end
            end
          end
        end
      end

      ListPage.new(objects: objects, prefixes: prefixes, next_marker: next_marker)
    end

    private def self.strip_store_prefix(key : String, prefix_with_slash : String) : String
      if !prefix_with_slash.empty? && key.starts_with?(prefix_with_slash)
        key[prefix_with_slash.size..]
      else
        key
      end
    end

    protected def self.parse_http_time_quietly(str : String) : Time?
      return nil if str.empty?
      HTTP.parse_time(str) || begin
        Time.parse_rfc3339(str)
      rescue Time::Format::Error
        nil
      end
    end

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
      raise ArgumentError.new("multipart_block_size must be positive") if @multipart_block_size <= 0_i64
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
      )
    end

    def close : Nil
      @connection_pool.close
    end

    # Streaming seekable `IO` backed by `RangeReadIO`.
    def open_read(path : String, &)
      io = open_read_io(path)
      begin
        yield io
      ensure
        io.close
      end
    end

    def open_read_io(path : String) : IO
      RangeReadIO.new(
        self,
        path,
        chunk_size: @range_chunk_size,
        max_cached_chunks: @range_max_cached_chunks,
      )
    end

    # Starts a streaming Block Blob multipart upload implementing `MultipartUpload`.
    def put_multipart(path : String) : MultipartUpload
      AzureBlockBlobUpload.new(
        store: self,
        path: path,
        block_size: @multipart_block_size.to_i32,
        concurrency: @multipart_concurrency,
      )
    end

    # Streaming write that performs a single BlockBlob PUT for small payloads and
    # seamlessly spills to Block Blob staging + commit once `@multipart_threshold` is reached.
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

    def head_size(path : String) : Int64
      head(path).size
    end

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

    def put(path : String, data : Bytes) : Nil
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_via_block_blob(path, data)
      else
        put_single_blob(path, data)
      end
    end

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

    def put_opts(path : String, data : Bytes, mode : PutMode = PutMode::Overwrite) : ObjectMeta
      case mode.kind
      when .overwrite?
        put_single_blob_meta(path, data)
      when .create?
        put_single_blob_meta(path, data, if_none_match: "*")
      when .update?
        put_single_blob_meta(path, data, if_match: mode.e_tag.not_nil!)
      else
        raise ArgumentError.new("Unsupported PutMode: #{mode.kind}")
      end
    end

    def list(prefix : String = "", max_results : Int32? = nil) : Array(String)
      if mr = max_results
        raise ArgumentError.new("max_results must be positive") if mr <= 0
      end

      full_prefix = full_list_prefix(prefix)
      keys = [] of String
      marker : String? = nil

      loop do
        params = URI::Params.new
        params["restype"] = "container"
        params["comp"] = "list"
        params["prefix"] = full_prefix unless full_prefix.empty?
        params["maxresults"] = max_results.to_s if max_results
        params["marker"] = marker if marker
        resource = "#{container_resource}?#{params}"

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

    def list_with_delimiter(prefix : String = "") : ListResult
      full_prefix = full_list_prefix(prefix)
      objects = [] of ObjectMeta
      common_prefixes = Set(String).new
      marker : String? = nil

      loop do
        params = URI::Params.new
        params["restype"] = "container"
        params["comp"] = "list"
        params["prefix"] = full_prefix unless full_prefix.empty?
        params["delimiter"] = "/"
        params["marker"] = marker if marker
        resource = "#{container_resource}?#{params}"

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

    def delete_many(paths : Array(String)) : Int32
      return 0 if paths.empty?
      if paths.size == 1
        delete(paths[0])
        return 1
      end

      worker_count = Math.min(DEFAULT_DELETE_CONCURRENCY, paths.size)
      next_idx = Atomic(Int32).new(0)
      cancelled = Atomic(Bool).new(false)
      done = Channel(Exception?).new(worker_count)

      worker_count.times do
        spawn do
          err : Exception? = nil
          begin
            loop do
              break if cancelled.get
              idx = next_idx.add(1)
              break if idx >= paths.size
              delete(paths[idx])
            end
          rescue ex
            cancelled.set(true)
            err = ex
          ensure
            done.send(err)
          end
        end
      end

      first_error : Exception? = nil
      worker_count.times do
        if err = done.receive
          first_error ||= err
        end
      end
      raise first_error if first_error
      paths.size
    end

    # Server-side Azure Blob copy via `PUT /{container}/{to}` with `x-ms-copy-source`.
    def copy(from : String, to : String) : Nil
      copy_blob(from, to, if_none_match: nil)
    end

    def copy_if_not_exists(from : String, to : String) : Nil
      copy_blob(from, to, if_none_match: "*")
    end

    def rename(from : String, to : String) : Nil
      if from == to
        head_size(from)
        return
      end
      copy(from, to)
      delete(from)
    end

    # --- Protected Block Blob primitives (used by `AzureBlockBlobUpload` & `AzureWriteIO`) ---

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

    protected def stage_block(path : String, block_id : String, data : Bytes) : Nil
      params = URI::Params.new
      params["comp"] = "block"
      params["blockid"] = block_id
      resource = "#{blob_resource(path)}?#{params}"

      execute_signed("PUT", resource, body: data) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore PutBlock #{path.inspect} block=#{block_id} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    protected def commit_block_list(
      path : String,
      block_ids : Array(String),
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : Nil
      params = URI::Params.new
      params["comp"] = "blocklist"
      resource = "#{blob_resource(path)}?#{params}"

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
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("AzureObjectStore PutBlockList #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    private def put_via_block_blob(
      path : String,
      data : Bytes,
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : Nil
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
      rescue ex
        upload.abort unless upload.closed?
        raise ex
      end
    end

    private def copy_blob(from : String, to : String, if_none_match : String?) : Nil
      resource = blob_resource(to)
      source_url = "#{@base_uri}#{blob_resource(from)}"
      headers = HTTP::Headers.new
      headers["x-ms-copy-source"] = source_url
      headers["If-None-Match"] = if_none_match if if_none_match

      execute_signed("PUT", resource, headers: headers, body: Bytes.empty) do |resp|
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
        nil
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
      "#{@base_path}/#{URI.encode_path_segment(@container)}"
    end

    private def blob_resource(path : String) : String
      encoded = AzureObjectStore.encode_blob_path(full_key(path))
      "#{container_resource}/#{encoded}"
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
      headers : HTTP::Headers = HTTP::Headers.new,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      attempt = 0

      loop do
        req_headers = headers.dup
        req_headers["Host"] = @host_header
        req_body = if b = body
                     req_headers["Content-Length"] = b.size.to_s
                     IO::Memory.new(b, writable: false)
                   else
                     nil
                   end

        request = HTTP::Request.new(method, resource, req_headers, req_body)
        @credentials_provider.apply_auth(request, @account)

        client = @connection_pool.checkout
        reusable = false
        retry_after : Time::Span? = nil
        should_retry = false
        handled_client = false
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            begin
              if attempt < @max_retries && retriable_status?(resp.status_code)
                retry_after = parse_retry_after(resp.headers["Retry-After"]?)
                drained = drain_response_body_quietly(resp)
                should_retry = true
                reusable = resp.keep_alive? && drained && resp.status_code < 500
                nil
              else
                val = yield resp
                drained = drain_response_body_quietly(resp)
                reusable = resp.keep_alive? && drained
                val
              end
            rescue ex : Exception
              user_error = ex
              reusable = false
              nil
            end
          end

          handled_client = true
          if reusable && user_error.nil?
            @connection_pool.checkin(client)
          else
            @connection_pool.discard(client)
          end

          if err = user_error
            raise err
          end

          if should_retry
            sleep_backoff(attempt, retry_after)
            attempt += 1
            next
          end

          return result.as(T)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error | OpenSSL::SSL::Error
          unless handled_client
            handled_client = true
            @connection_pool.discard(client)
          end
          if attempt < @max_retries
            sleep_backoff(attempt, nil)
            attempt += 1
            next
          end
          raise ex
        ensure
          unless handled_client
            @connection_pool.discard(client)
          end
        end
      end
    end

    private def read_body_string(resp : HTTP::Client::Response) : String
      if io = resp.body_io?
        io.gets_to_end
      else
        ""
      end
    end

    private def read_body_bytes(resp : HTTP::Client::Response) : Bytes
      if io = resp.body_io?
        io.getb_to_end
      else
        Bytes.empty
      end
    end

    private def drain_response_body_quietly(resp : HTTP::Client::Response) : Bool
      if io = resp.body_io?
        io.skip_to_end
      end
      true
    rescue
      false
    end

    private def retriable_status?(status_code : Int32) : Bool
      RETRIABLE_STATUS_CODES.includes?(status_code)
    end

    private def parse_retry_after(header : String?) : Time::Span?
      return nil unless header
      if secs = header.strip.to_i64?
        secs > 0 ? secs.seconds : nil
      else
        nil
      end
    end

    private def sleep_backoff(attempt : Int32, retry_after : Time::Span?) : Nil
      if ra = retry_after
        sleep(ra)
        return
      end
      return if @base_backoff_ms <= 0
      exp_ms = @base_backoff_ms.to_i64 * (1_i64 << Math.min(attempt, 10))
      capped_ms = Math.min(exp_ms, DEFAULT_MAX_BACKOFF_MS)
      jittered_ms = (capped_ms * 0.5 + Random.rand * capped_ms * 0.5).to_i64
      sleep(jittered_ms.milliseconds) if jittered_ms > 0
    end
  end

  alias Azure = AzureObjectStore
end
