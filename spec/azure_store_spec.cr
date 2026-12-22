require "./spec_helper"
require "base64"
require "http/server"
require "openssl/hmac"
require "sync"
require "xml"

private TEST_ACCOUNT     = "queriouslake"
private TEST_ACCOUNT_KEY = Base64.strict_encode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

private class MockAzureBlob
  property data : Bytes
  property etag : String
  property version_id : String
  property last_modified : Time

  def initialize(@data : Bytes, @etag : String, @version_id : String, @last_modified : Time = Time.utc)
  end
end

private class MockAzureServer
  getter port : Int32
  property list_page_size : Int32 = 1000
  property fail_next_statuses : Array(Int32) = [] of Int32
  property conflict_on_create_collision : Bool = false
  property async_copy_polls_before_done : Int32 = 0
  property async_copy_final_status : String = "success"
  property unauthorized_on_auth_failure : Bool = false
  property expected_bearer : String? = nil
  getter request_count : Int32 = 0
  getter staged_blocks_count : Int32 = 0
  getter recorded_block_ids : Array(String) = [] of String
  getter last_auth_header : String? = nil
  getter last_x_ms_version : String? = nil
  getter last_copy_source : String? = nil
  getter last_raw_query : String? = nil
  getter copy_head_polls : Int32 = 0

  @server : HTTP::Server
  @mutex = Sync::Mutex.new
  @blobs = Hash(String, MockAzureBlob).new
  @staged_blocks = Hash(String, Hash(String, Bytes)).new
  @pending_copies = Hash(String, Int32).new
  @next_ver : Int64 = 1_i64
  @verify_shared_key_account : String?
  @verify_shared_key_raw : Bytes?
  @expected_sas_sig : String?

  def initialize(
    verify_shared_key_account : String? = nil,
    verify_shared_key_base64 : String? = nil,
    @expected_sas_sig : String? = nil,
    @expected_bearer : String? = nil,
  )
    @verify_shared_key_account = verify_shared_key_account
    @verify_shared_key_raw = verify_shared_key_base64.try { |k| Base64.decode(k) }

    @server = HTTP::Server.new do |ctx|
      handle(ctx)
    end
    addr = @server.bind_tcp("127.0.0.1", 0)
    @port = addr.port
    spawn { @server.listen }
  end

  def endpoint : String
    "http://127.0.0.1:#{@port}"
  end

  def close : Nil
    @server.close
  rescue
  end

  private def handle(ctx : HTTP::Server::Context) : Nil
    req = ctx.request
    resp = ctx.response

    @mutex.synchronize do
      @request_count += 1
      @last_auth_header = req.headers["Authorization"]?
      @last_x_ms_version = req.headers["x-ms-version"]?
      @last_raw_query = req.query

      unless verify_auth(req)
        req.body.try(&.skip_to_end)
        resp.status_code = @unauthorized_on_auth_failure ? 401 : 403
        resp.print("<Error><Code>AuthenticationFailed</Code></Error>")
        return
      end

      unless @fail_next_statuses.empty?
        req.body.try(&.skip_to_end)
        status = @fail_next_statuses.shift
        resp.status_code = status
        resp.print("<Error><Code>ServerBusy</Code></Error>")
        return
      end
    end

    path = req.path
    params = req.query_params

    # Container list: GET /{container}?restype=container&comp=list
    if req.method == "GET" && params["restype"]? == "container" && params["comp"]? == "list"
      container = path.lstrip('/').split('/', 2).first
      handle_list(resp, container, params["prefix"]? || "", params["delimiter"]?, params["marker"]?, params["maxresults"]?.try(&.to_i?))
      return
    end

    # Blob path: /{container}/{blob...}
    trimmed = path.lstrip('/')
    slash = trimmed.index('/')
    unless slash
      resp.status_code = 400
      resp.print("Missing blob path")
      return
    end
    container = URI.decode(trimmed[0, slash])
    blob_name = URI.decode(trimmed[(slash + 1)..])
    key = "#{container}/#{blob_name}"

    case req.method
    when "GET"
      handle_get(req, resp, key)
    when "HEAD"
      handle_head(resp, key)
    when "PUT"
      comp = params["comp"]?
      if comp == "block"
        block_id = params["blockid"]? || ""
        body = req.body.try(&.getb_to_end) || Bytes.empty
        handle_put_block(resp, key, block_id, body)
      elsif comp == "blocklist"
        body = req.body.try(&.gets_to_end) || ""
        handle_put_block_list(req, resp, key, body)
      elsif copy_src = req.headers["x-ms-copy-source"]?
        req.body.try(&.skip_to_end)
        handle_copy(req, resp, key, copy_src)
      else
        body = req.body.try(&.getb_to_end) || Bytes.empty
        handle_put_blob(req, resp, key, body)
      end
    when "DELETE"
      handle_delete(resp, key)
    else
      resp.status_code = 405
    end
  end

  private def verify_auth(req : HTTP::Request) : Bool
    if (acc = @verify_shared_key_account) && (raw_key = @verify_shared_key_raw)
      auth = req.headers["Authorization"]?
      return false unless auth && auth.starts_with?("SharedKey #{acc}:")
      provided_sig = auth[("SharedKey #{acc}:".size)..]
      sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, acc)
      expected_sig = ObjectStore::AzureSharedKey.compute_signature(raw_key, sts)
      return provided_sig == expected_sig
    end

    if exp_sig = @expected_sas_sig
      return req.query_params["sig"]? == exp_sig
    end

    if exp_bearer = @expected_bearer
      return req.headers["Authorization"]? == "Bearer #{exp_bearer}"
    end

    true
  end

  private def mock_etag_matches?(actual : String, expected : String) : Bool
    return true if expected == "*"
    actual.strip('"') == expected.strip('"')
  end

  private def check_write_preconditions(existing : MockAzureBlob?, if_none_match : String?, if_match : String?) : Int32?
    if inm = if_none_match
      if inm == "*" && existing
        return @conflict_on_create_collision ? 409 : 412
      end
    end
    if im = if_match
      unless existing && mock_etag_matches?(existing.etag, im)
        return 412
      end
    end
    nil
  end

  private def handle_put_blob(req : HTTP::Request, resp : HTTP::Server::Response, key : String, body : Bytes) : Nil
    if req.headers["x-ms-blob-type"]? != "BlockBlob"
      resp.status_code = 400
      resp.print("Missing x-ms-blob-type: BlockBlob")
      return
    end

    @mutex.synchronize do
      if err_code = check_write_preconditions(@blobs[key]?, req.headers["If-None-Match"]?, req.headers["If-Match"]?)
        resp.status_code = err_code
        resp.print("<Error><Code>ConditionNotMet</Code></Error>")
        return
      end

      @next_ver += 1_i64
      ver = "2026-12-19T00:00:#{sprintf("%02d", @next_ver % 60)}.0000000Z-#{@next_ver}"
      etag = "\"0x8D#{@next_ver}\""
      copy = Bytes.new(body.size)
      body.copy_to(copy)
      blob = MockAzureBlob.new(copy, etag, ver, Time.utc)
      @blobs[key] = blob

      resp.status_code = 201
      resp.headers["ETag"] = blob.etag
      resp.headers["Last-Modified"] = Time::Format::HTTP_DATE.format(blob.last_modified.to_utc)
      resp.headers["x-ms-version-id"] = blob.version_id
    end
  end

  private def handle_put_block(resp : HTTP::Server::Response, key : String, block_id : String, body : Bytes) : Nil
    @mutex.synchronize do
      blocks = @staged_blocks[key] ||= Hash(String, Bytes).new
      copy = Bytes.new(body.size)
      body.copy_to(copy)
      blocks[block_id] = copy
      @staged_blocks_count += 1
      @recorded_block_ids << block_id
    end
    resp.status_code = 201
  end

  private def handle_put_block_list(req : HTTP::Request, resp : HTTP::Server::Response, key : String, xml_body : String) : Nil
    doc = XML.parse(xml_body)
    ids = doc.xpath_nodes("//Latest").map(&.content)

    @mutex.synchronize do
      if err_code = check_write_preconditions(@blobs[key]?, req.headers["If-None-Match"]?, req.headers["If-Match"]?)
        resp.status_code = err_code
        return
      end

      staged = @staged_blocks[key]? || Hash(String, Bytes).new
      combined = IO::Memory.new
      ids.each do |id|
        blk = staged[id]?
        unless blk
          resp.status_code = 400
          resp.print("Missing staged block #{id}")
          return
        end
        combined.write(blk)
      end

      @staged_blocks.delete(key)
      @next_ver += 1_i64
      ver = "2026-12-19T00:00:00.0000000Z-#{@next_ver}"
      etag = "\"0x8D#{@next_ver}\""
      final_bytes = Bytes.new(combined.size)
      combined.to_slice.copy_to(final_bytes)
      blob = MockAzureBlob.new(final_bytes, etag, ver, Time.utc)
      @blobs[key] = blob

      resp.status_code = 201
      resp.headers["ETag"] = blob.etag
      resp.headers["Last-Modified"] = Time::Format::HTTP_DATE.format(blob.last_modified.to_utc)
      resp.headers["x-ms-version-id"] = blob.version_id
    end
  end

  private def handle_copy(req : HTTP::Request, resp : HTTP::Server::Response, dst_key : String, copy_src : String) : Nil
    src_uri = URI.parse(copy_src)
    trimmed = src_uri.path.lstrip('/')
    slash = trimmed.index('/')
    unless slash
      resp.status_code = 400
      return
    end
    src_key = "#{URI.decode(trimmed[0, slash])}/#{URI.decode(trimmed[(slash + 1)..])}"

    @mutex.synchronize do
      @last_copy_source = copy_src
      src = @blobs[src_key]?
      unless src
        resp.status_code = 404
        return
      end
      if err_code = check_write_preconditions(@blobs[dst_key]?, req.headers["If-None-Match"]?, req.headers["If-Match"]?)
        resp.status_code = err_code
        return
      end

      @next_ver += 1_i64
      copy = Bytes.new(src.data.size)
      src.data.copy_to(copy)
      @blobs[dst_key] = MockAzureBlob.new(copy, "\"0x8D#{@next_ver}\"", "v-#{@next_ver}", Time.utc)
      resp.status_code = 202
      if @async_copy_polls_before_done > 0
        @pending_copies[dst_key] = @async_copy_polls_before_done
        resp.headers["x-ms-copy-status"] = "pending"
      else
        resp.headers["x-ms-copy-status"] = "success"
      end
    end
  end

  private def handle_get(req : HTTP::Request, resp : HTTP::Server::Response, key : String) : Nil
    blob = @mutex.synchronize { @blobs[key]? }
    unless blob
      resp.status_code = 404
      resp.print("<Error><Code>BlobNotFound</Code></Error>")
      return
    end

    if im = req.headers["If-Match"]?
      unless mock_etag_matches?(blob.etag, im)
        resp.status_code = 412
        return
      end
    end

    if inm = req.headers["If-None-Match"]?
      if mock_etag_matches?(blob.etag, inm)
        resp.status_code = 304
        return
      end
    end

    resp.headers["ETag"] = blob.etag
    resp.headers["Last-Modified"] = Time::Format::HTTP_DATE.format(blob.last_modified.to_utc)
    resp.headers["x-ms-version-id"] = blob.version_id

    if range = (req.headers["x-ms-range"]? || req.headers["Range"]?)
      if m = range.match(/\Abytes=(\d+)-(\d*)\z/)
        start = m[1].to_i64
        if start >= blob.data.size.to_i64
          resp.status_code = 416
          return
        end
        last = m[2].empty? ? (blob.data.size.to_i64 - 1_i64) : Math.min(m[2].to_i64, blob.data.size.to_i64 - 1_i64)
        len = (last - start + 1_i64).to_i32
        resp.status_code = 206
        resp.headers["Content-Range"] = "bytes #{start}-#{last}/#{blob.data.size}"
        resp.content_length = len
        resp.write(blob.data[start.to_i32, len])
        return
      end
    end

    resp.status_code = 200
    resp.content_length = blob.data.size
    resp.write(blob.data)
  end

  private def handle_head(resp : HTTP::Server::Response, key : String) : Nil
    blob, copy_status = @mutex.synchronize do
      b = @blobs[key]?
      st : String? = nil
      if remaining = @pending_copies[key]?
        @copy_head_polls += 1
        if remaining > 1
          @pending_copies[key] = remaining - 1
          st = "pending"
        else
          @pending_copies.delete(key)
          st = @async_copy_final_status
        end
      end
      {b, st}
    end
    unless blob
      resp.status_code = 404
      return
    end
    resp.status_code = 200
    resp.headers["Content-Length"] = blob.data.size.to_s
    resp.headers["ETag"] = blob.etag
    resp.headers["Last-Modified"] = Time::Format::HTTP_DATE.format(blob.last_modified.to_utc)
    resp.headers["x-ms-version-id"] = blob.version_id
    if st = copy_status
      resp.headers["x-ms-copy-status"] = st
    end
  end

  private def handle_delete(resp : HTTP::Server::Response, key : String) : Nil
    existed = @mutex.synchronize { !@blobs.delete(key).nil? }
    resp.status_code = existed ? 202 : 404
  end

  private def handle_list(
    resp : HTTP::Server::Response,
    container : String,
    prefix : String,
    delimiter : String?,
    marker : String?,
    max_results : Int32?,
  ) : Nil
    @mutex.synchronize do
      container_prefix = "#{container}/"
      all_matching = [] of {String, MockAzureBlob}
      @blobs.each do |k, blob|
        next unless k.starts_with?(container_prefix)
        name = k[container_prefix.size..]
        next unless name.starts_with?(prefix)
        all_matching << {name, blob}
      end
      all_matching.sort_by!(&.[0])

      items = [] of {String, MockAzureBlob}
      prefixes_set = Set(String).new

      if delim = delimiter
        all_matching.each do |name, blob|
          suffix = name[prefix.size..]
          if idx = suffix.index(delim)
            prefixes_set << name[0, prefix.size + idx + delim.size]
          else
            items << {name, blob}
          end
        end
      else
        items = all_matching
      end

      page_limit = max_results || @list_page_size
      offset = marker.try(&.to_i?) || 0
      page_items = items[offset, page_limit]? || [] of {String, MockAzureBlob}
      next_offset = offset + page_items.size
      next_marker = next_offset < items.size ? next_offset.to_s : ""
      sorted_prefixes = offset == 0 ? prefixes_set.to_a.sort! : [] of String

      xml = String.build do |io|
        io << %(<?xml version="1.0" encoding="utf-8"?>)
        io << %(<EnumerationResults ContainerName="#{container}">)
        io << %(<Prefix>#{prefix}</Prefix>)
        io << %(<Blobs>)
        page_items.each do |name, blob|
          io << %(<Blob>)
          io << %(<Name>#{name}</Name>)
          io << %(<VersionId>#{blob.version_id}</VersionId>)
          io << %(<Properties>)
          io << %(<Last-Modified>#{Time::Format::HTTP_DATE.format(blob.last_modified.to_utc)}</Last-Modified>)
          io << %(<Etag>#{blob.etag}</Etag>)
          io << %(<Content-Length>#{blob.data.size}</Content-Length>)
          io << %(</Properties>)
          io << %(</Blob>)
        end
        sorted_prefixes.each do |p|
          io << %(<BlobPrefix><Name>#{p}</Name></BlobPrefix>)
        end
        io << %(</Blobs>)
        io << %(<NextMarker>#{next_marker}</NextMarker>)
        io << %(</EnumerationResults>)
      end

      resp.status_code = 200
      resp.content_type = "application/xml"
      resp.print(xml)
    end
  end
end

describe ObjectStore::AzureObjectStore do
  it "signs requests with valid Azure SharedKey HMAC-SHA256 and performs full CRUD" do
    server = MockAzureServer.new(
      verify_shared_key_account: TEST_ACCOUNT,
      verify_shared_key_base64: TEST_ACCOUNT_KEY,
    )
    store = ObjectStore::Azure.new(
      account: TEST_ACCOUNT,
      container: "lakehouse",
      account_key: TEST_ACCOUNT_KEY,
      endpoint: server.endpoint,
    )

    begin
      store.exists?("dir/hello.txt").should be_false
      store.get_if_exists("dir/hello.txt").should be_nil
      expect_raises(ObjectStore::NotFoundError) { store.get("dir/hello.txt") }
      expect_raises(ObjectStore::NotFoundError) { store.head("dir/hello.txt") }

      payload = "hello from azure blob!".to_slice
      store.put("dir/hello.txt", payload)
      pool_after_put = store.connection_pool.created_count

      server.last_x_ms_version.should eq(ObjectStore::AzureSharedKey::API_VERSION)
      server.last_auth_header.not_nil!.starts_with?("SharedKey #{TEST_ACCOUNT}:").should be_true

      store.exists?("dir/hello.txt").should be_true
      store.get("dir/hello.txt").should eq(payload)
      store.get_if_exists("dir/hello.txt").should eq(payload)

      meta = store.head("dir/hello.txt")
      meta.path.should eq("dir/hello.txt")
      meta.size.should eq(payload.size.to_i64)
      meta.e_tag.should_not be_nil
      meta.last_modified.should_not be_nil
      meta.version.should_not be_nil
      store.head_size("dir/hello.txt").should eq(payload.size.to_i64)

      # Keep-alive pooling reused a single connection across subsequent requests
      store.connection_pool.created_count.should eq(pool_after_put)

      store.delete("dir/hello.txt")
      store.exists?("dir/hello.txt").should be_false
      store.delete("dir/hello.txt") # idempotent on 404

      # delete_many
      5.times { |i| store.put("batch/item-#{i}.bin", "x#{i}".to_slice) }
      store.delete_many((0...5).map { |i| "batch/item-#{i}.bin" }).should eq(5)
      store.list("batch/").should be_empty
    ensure
      store.close
      server.close
    end
  end

  it "rejects invalid SharedKey signatures" do
    server = MockAzureServer.new(
      verify_shared_key_account: TEST_ACCOUNT,
      verify_shared_key_base64: TEST_ACCOUNT_KEY,
    )
    wrong_key = Base64.strict_encode("wrongkeywrongkeywrongkeywrongkey")
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "lakehouse",
      account_key: wrong_key,
      endpoint: server.endpoint,
    )

    begin
      expect_raises(ObjectStore::Error, /403/) do
        store.put("bad.txt", "nope".to_slice)
      end
    ensure
      store.close
      server.close
    end
  end

  it "supports SAS, Bearer, and Azure IMDS Managed Identity authentication" do
    # 1. SAS auth
    sas_server = MockAzureServer.new(expected_sas_sig: "mySigToken123")
    sas_store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "sas-container",
      sas_token: "?sv=2023-11-03&ss=b&srt=o&sp=rwd&sig=mySigToken123",
      endpoint: sas_server.endpoint,
    )
    begin
      sas_store.put("a.txt", "sas-ok".to_slice)
      String.new(sas_store.get("a.txt")).should eq("sas-ok")
    ensure
      sas_store.close
      sas_server.close
    end

    # 2. Managed Identity IMDS auth
    imds_seen_metadata : String? = nil
    imds_seen_resource : String? = nil
    imds_calls = 0

    imds_server = HTTP::Server.new do |ctx|
      imds_seen_metadata = ctx.request.headers["Metadata"]?
      imds_seen_resource = ctx.request.query_params["resource"]?
      imds_calls += 1
      if imds_seen_metadata != "true"
        ctx.response.status_code = 400
      else
        exp = (Time.utc + 1.hour).to_unix
        ctx.response.status_code = 200
        ctx.response.content_type = "application/json"
        ctx.response.print(%({"access_token":"mi-token-#{imds_calls}","expires_on":"#{exp}","resource":"https://storage.azure.com/"}))
      end
    end
    imds_addr = imds_server.bind_tcp("127.0.0.1", 0)
    spawn { imds_server.listen }

    blob_server = MockAzureServer.new(expected_bearer: "mi-token-1")
    mi_provider = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
      endpoint: "http://127.0.0.1:#{imds_addr.port}",
    )
    mi_store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "mi-container",
      credentials_provider: mi_provider,
      endpoint: blob_server.endpoint,
    )
    begin
      mi_store.put("mi.txt", "managed-id".to_slice)
      String.new(mi_store.get("mi.txt")).should eq("managed-id")
      imds_seen_metadata.should eq("true")
      imds_seen_resource.should eq("https://storage.azure.com/")
      imds_calls.should eq(1)
      mi_provider.refresh_count.should eq(1_i64)
    ensure
      mi_store.close
      blob_server.close
      imds_server.close rescue nil
    end
  end

  it "supports get_range (x-ms-range), get_ranges, and RangeReadIO via open_read" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "range-c",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
      range_chunk_size: 16,
      range_max_cached_chunks: 4,
    )

    begin
      content = Bytes.new(100) { |i| i.to_u8 }
      store.put("file.bin", content)

      store.get_range("file.bin", 12_i64, 18_i64).should eq(content[12, 18])
      store.get_range("file.bin", 95_i64, 20_i64).should eq(content[95, 5])
      store.get_range("file.bin", 200_i64, 10_i64).should eq(Bytes.empty)

      store.open_read("file.bin") do |io|
        rio = io.as(ObjectStore::RangeReadIO)
        rio.size.should eq(100_i64)
        buf = Bytes.new(8)
        rio.seek(-8, IO::Seek::End)
        rio.read_fully(buf)
        buf.should eq(content[92, 8])

        rio.seek(0, IO::Seek::Set)
        rio.read_fully(buf)
        buf.should eq(content[0, 8])

        rio.seek(2, IO::Seek::Set)
        small = Bytes.new(4)
        rio.read_fully(small)
        small.should eq(content[2, 4])
        rio.cache_hit_count.should be >= 1_i64
      end
    ensure
      store.close
      server.close
    end
  end

  it "supports CAS via put_if_absent and put_opts (409 & 412 -> PreconditionFailedError)" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "cas-c",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
    )

    begin
      store.put_if_absent("lock.json", "v1".to_slice).should be_true
      store.put_if_absent("lock.json", "v2".to_slice).should be_false
      String.new(store.get("lock.json")).should eq("v1")

      # Test both 409 Conflict and 412 Precondition Failed mapping
      server.conflict_on_create_collision = true
      expect_raises(ObjectStore::PreconditionFailedError) do
        store.put_opts("lock.json", "v3".to_slice, ObjectStore::PutMode::Create)
      end
      server.conflict_on_create_collision = false

      meta1 = store.put_opts("state.json", "s1".to_slice, ObjectStore::PutMode::Create)
      etag1 = meta1.e_tag.not_nil!

      meta2 = store.put_opts("state.json", "s2".to_slice, ObjectStore::PutMode.update(etag1))
      meta2.e_tag.should_not eq(etag1)
      String.new(store.get("state.json")).should eq("s2")

      expect_raises(ObjectStore::PreconditionFailedError) do
        store.put_opts("state.json", "s3-stale".to_slice, ObjectStore::PutMode.update(etag1))
      end
    ensure
      store.close
      server.close
    end
  end

  it "supports conditional reads via get_opts (304 NotModifiedError and 412 PreconditionFailedError)" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "cond-c",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
    )

    begin
      meta = store.put_opts("doc.txt", "hello".to_slice, ObjectStore::PutMode::Create)
      etag = meta.e_tag.not_nil!

      String.new(store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_match: etag))).should eq("hello")

      expect_raises(ObjectStore::PreconditionFailedError) do
        store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_match: "\"stale\""))
      end

      expect_raises(ObjectStore::NotModifiedError) do
        store.get_opts("doc.txt", ObjectStore::GetOptions.new(if_none_match: etag))
      end
    ensure
      store.close
      server.close
    end
  end

  it "supports paginated XML list and list_with_delimiter" do
    server = MockAzureServer.new(
      verify_shared_key_account: TEST_ACCOUNT,
      verify_shared_key_base64: TEST_ACCOUNT_KEY,
    )
    server.list_page_size = 2
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "list-c",
      account_key: TEST_ACCOUNT_KEY,
      endpoint: server.endpoint,
    )

    begin
      [
        "warehouse/README.md",
        "warehouse/events/2026/a.parquet",
        "warehouse/events/2026/b.parquet",
        "warehouse/users/u.parquet",
        "warehouse/manifest.json",
        "other/x.txt",
      ].each { |k| store.put(k, k.to_slice) }

      store.list("warehouse/").should eq([
        "warehouse/README.md",
        "warehouse/events/2026/a.parquet",
        "warehouse/events/2026/b.parquet",
        "warehouse/manifest.json",
        "warehouse/users/u.parquet",
      ])

      delim = store.list_with_delimiter("warehouse/")
      delim.objects.map(&.path).should eq(["warehouse/README.md", "warehouse/manifest.json"])
      delim.common_prefixes.should eq(["warehouse/events/", "warehouse/users/"])
    ensure
      store.close
      server.close
    end
  end

  it "supports server-side copy (x-ms-copy-source), copy_if_not_exists, and rename" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "copy-c",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
    )

    begin
      store.put("src/a.txt", "copy-me".to_slice)
      store.copy("src/a.txt", "dst/b.txt")
      String.new(store.get("dst/b.txt")).should eq("copy-me")

      expect_raises(ObjectStore::PreconditionFailedError) do
        store.copy_if_not_exists("src/a.txt", "dst/b.txt")
      end

      store.copy_if_not_exists("src/a.txt", "dst/c.txt")
      store.rename("dst/c.txt", "dst/d.txt")
      store.exists?("dst/c.txt").should be_false
      String.new(store.get("dst/d.txt")).should eq("copy-me")
    ensure
      store.close
      server.close
    end
  end

  it "supports streaming Block Blob multipart upload, open_write spillover, and clean abort" do
    server = MockAzureServer.new(
      verify_shared_key_account: TEST_ACCOUNT,
      verify_shared_key_base64: TEST_ACCOUNT_KEY,
    )
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "block-c",
      account_key: TEST_ACCOUNT_KEY,
      endpoint: server.endpoint,
      multipart_threshold: 64_i64,
      multipart_block_size: 32_i64,
      multipart_concurrency: 2,
    )

    begin
      payload = Bytes.new(115) { |i| (i & 0xff).to_u8 }
      store.put_multipart("multi/blob.bin") do |up|
        up.put_part(payload[0, 25])
        up.put_part(payload[25, 50])
        up.put_part(payload[75, 40])
      end
      store.get("multi/blob.bin").should eq(payload)
      server.staged_blocks_count.should eq(4)

      # open_write spilling over multipart_threshold
      store.open_write("multi/stream.bin") do |io|
        io.write(payload[0, 40])
        io.write(payload[40, 75])
      end
      store.get("multi/stream.bin").should eq(payload)

      # Abort does not commit blob
      expect_raises(Exception, "abort test") do
        store.put_multipart("multi/aborted.bin") do |up|
          up.put_part(Bytes.new(80, 0x77_u8))
          raise "abort test"
        end
      end
      store.exists?("multi/aborted.bin").should be_false
    ensure
      store.close
      server.close
    end
  end

  it "retries transient HTTP 503 and 429 responses with backoff" do
    server = MockAzureServer.new
    server.fail_next_statuses = [503, 429]
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "retry-c",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
      max_retries: 3,
      base_backoff_ms: 5,
    )

    begin
      store.put("retry.txt", "recovered".to_slice)
      String.new(store.get("retry.txt")).should eq("recovered")
      server.request_count.should be >= 4
    ensure
      store.close
      server.close
    end
  end

  it "constructs prefix-scoped stores via AzureObjectStore.from_uri for az:// and abfs:// URIs" do
    server = MockAzureServer.new

    store_az = ObjectStore::AzureObjectStore.from_uri(
      "az://my-container/tenant-a/warehouse/",
      account: TEST_ACCOUNT,
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
    )
    store_abfs = ObjectStore::AzureObjectStore.from_uri(
      "abfs://analytics@myacct.dfs.core.windows.net/lake/v1",
      endpoint: server.endpoint,
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
    )

    begin
      store_az.account.should eq(TEST_ACCOUNT)
      store_az.container.should eq("my-container")
      store_az.prefix.should eq("tenant-a/warehouse")

      store_az.put("tbl/part-0.parquet", "az-data".to_slice)
      String.new(store_az.get("tbl/part-0.parquet")).should eq("az-data")
      store_az.list.should eq(["tbl/part-0.parquet"])

      store_abfs.account.should eq("myacct")
      store_abfs.container.should eq("analytics")
      store_abfs.prefix.should eq("lake/v1")

      store_abfs.put("events/p0.parquet", "abfs-data".to_slice)
      String.new(store_abfs.get("events/p0.parquet")).should eq("abfs-data")
      store_abfs.list_with_delimiter.common_prefixes.should eq(["events/"])

      expect_raises(ArgumentError) do
        ObjectStore::AzureObjectStore.from_uri("gs://wrong-scheme/prefix")
      end
    ensure
      store_az.close
      store_abfs.close
      server.close
    end
  end

  it "supports BearerAzureCredentialsProvider and canonicalizes SharedKey headers & query params" do
    bearer_server = MockAzureServer.new(expected_bearer: "static-oauth-token")
    bearer_store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "bearer-c",
      bearer_token: "static-oauth-token",
      endpoint: bearer_server.endpoint,
    )
    begin
      bearer_store.put("b.txt", "bearer-ok".to_slice)
      String.new(bearer_store.get("b.txt")).should eq("bearer-ok")
    ensure
      bearer_store.close
      bearer_server.close
    end

    # Verify canonical StringToSign formatting directly
    headers = HTTP::Headers{
      "x-ms-version"   => "2023-11-03",
      "x-ms-date"      => "Sat, 19 Dec 2026 05:00:00 GMT",
      "x-ms-blob-type" => "BlockBlob",
      "Content-Length" => "0",
      "Content-Type"   => "application/octet-stream",
    }
    req = HTTP::Request.new("PUT", "/mycontainer/dir/file.bin?restype=container&comp=list", headers)
    sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, "myacct")
    lines = sts.split('\n')
    lines[0].should eq("PUT")
    lines[3].should eq("") # Content-Length 0 must be empty
    lines[5].should eq("application/octet-stream")
    sts.should contain("x-ms-blob-type:BlockBlob\nx-ms-date:Sat, 19 Dec 2026 05:00:00 GMT\nx-ms-version:2023-11-03\n")
    sts.should end_with("/myacct/mycontainer/dir/file.bin\ncomp:list\nrestype:container")
  end

  it "parses Azure XML list edge cases (entities, CDATA, comments, nested Metadata, BOM, self-closing tags)" do
    xml = "\u{FEFF}" + <<-XML
      <?xml version="1.0" encoding="utf-8"?>
      <!-- leading comment -->
      <EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/" ContainerName="c">
        <Blobs>
          <Blob>
            <Name>pfx/a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&#x2F;f.parquet</Name>
            <VersionId>  v-1  </VersionId>
            <Metadata><Name>must-not-overwrite</Name></Metadata>
            <Properties>
              <Last-Modified>Thu, 29 Feb 2024 12:34:56 GMT</Last-Modified>
              <Etag>&quot;0x8DC00001&quot;</Etag>
              <Content-Length> 42000 </Content-Length>
              <BlobType>BlockBlob</BlobType>
            </Properties>
          </Blob>
          <Blob>
            <Name><![CDATA[pfx/cdata&raw<name>.bin]]></Name>
            <VersionId/>
            <Properties>
              <Last-Modified>2026-12-19T06:00:00Z</Last-Modified>
              <Etag/>
              <Content-Length>128</Content-Length>
            </Properties>
          </Blob>
          <BlobPrefix><Name>pfx/sub&amp;dir/</Name></BlobPrefix>
        </Blobs>
        <NextMarker>tok&amp;1</NextMarker>
      </EnumerationResults>
      XML

    page = ObjectStore::AzureObjectStore.parse_list_xml(xml, strip_prefix: "pfx/")
    page.next_marker.should eq("tok&1")
    page.prefixes.should eq(["sub&dir/"])
    page.objects.size.should eq(2)

    page.objects[0].path.should eq("a&b<c>\"d\"'e/f.parquet")
    page.objects[0].size.should eq(42_000_i64)
    page.objects[0].e_tag.should eq("\"0x8DC00001\"")
    page.objects[0].version.should eq("v-1")
    page.objects[0].last_modified.should eq(Time.utc(2024, 2, 29, 12, 34, 56))

    page.objects[1].path.should eq("cdata&raw<name>.bin")
    page.objects[1].size.should eq(128_i64)
    page.objects[1].e_tag.should be_nil
    page.objects[1].version.should be_nil
    page.objects[1].last_modified.should eq(Time.utc(2026, 12, 19, 6, 0, 0))

    empty_page = ObjectStore::AzureObjectStore.parse_list_xml(%(<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>))
    empty_page.objects.should be_empty
    empty_page.prefixes.should be_empty
    empty_page.next_marker.should be_nil
  end

  it "parses Azure XML with UTF-8 names, entities (&#x27;), arbitrary order, nested unknowns, RFC850 & non-UTC dates, and date cache transitions" do
    xml = <<-XML
      <?xml version="1.0" encoding="utf-8"?>
      <EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/" ContainerName="c">
        <Blobs>
          <Blob extra="1">
            <Properties xml:space="default">
              <Content-Length>9876543210</Content-Length>
              <CustomNested><Etag>"must-ignore"</Etag><Content-Length>1</Content-Length></CustomNested>
              <BlobType>BlockBlob</BlobType>
              <Etag>"0xAAA1"</Etag>
              <Last-Modified>Sun, 06 Nov 1994 08:49:37 GMT</Last-Modified>
            </Properties>
            <Name>pfx/café_日本語_🚀_don&#x27;t&amp;lt&lt;ok.parquet</Name>
          </Blob>
          <Blob>
            <Name>pfx/same-ts-cache-hit.parquet</Name>
            <Properties>
              <Last-Modified>Sun, 06 Nov 1994 08:49:37 GMT</Last-Modified>
              <Etag>"0xAAA2"</Etag>
              <Content-Length>0</Content-Length>
            </Properties>
          </Blob>
          <Blob>
            <Name>pfx/rfc850-date.parquet</Name>
            <Properties>
              <Last-Modified>Sunday, 06-Nov-94 08:49:37 GMT</Last-Modified>
              <Etag>"0xAAA3"</Etag>
              <Content-Length>512</Content-Length>
            </Properties>
          </Blob>
          <Blob>
            <Name>pfx/non-utc-rfc3339.parquet</Name>
            <Properties>
              <Last-Modified>2026-12-19T08:30:00+02:00</Last-Modified>
              <Etag>"0xAAA4"</Etag>
              <Content-Length>1024</Content-Length>
            </Properties>
          </Blob>
          <Blob>
            <Name>pfx/utf8_alignment_é_ü_ñ_漢字.bin</Name>
            <Properties>
              <Last-Modified>Sat, 19 Dec 2026 06:00:00 GMT</Last-Modified>
              <Etag>"0xAAA5"</Etag>
              <Content-Length>4096</Content-Length>
            </Properties>
          </Blob>
          <BlobPrefix><Name>pfx/dir_日本語/</Name></BlobPrefix>
          <BlobPrefix><Name>pfx/dir&#x27;2/</Name></BlobPrefix>
        </Blobs>
        <NextMarker>marker-next-2</NextMarker>
      </EnumerationResults>
      XML

    page = ObjectStore::AzureObjectStore.parse_list_xml(xml, strip_prefix: "pfx/")
    page.next_marker.should eq("marker-next-2")
    page.prefixes.should eq(["dir_日本語/", "dir'2/"])
    page.objects.size.should eq(5)

    # Blob 0: arbitrary order, attributes, nested unknown property ignored, UTF-8 + &#x27; + &amp; + &lt;
    o0 = page.objects[0]
    o0.path.should eq("café_日本語_🚀_don't&lt<ok.parquet")
    o0.path.ascii_only?.should be_false
    o0.path.size.should be < o0.path.bytesize
    o0.size.should eq(9_876_543_210_i64)
    o0.e_tag.should eq(%("0xAAA1"))
    o0.last_modified.should eq(Time.utc(1994, 11, 6, 8, 49, 37))

    # Blob 1: 1-slot raw-byte cache hit for identical 29-byte RFC 1123 date
    o1 = page.objects[1]
    o1.path.should eq("same-ts-cache-hit.parquet")
    o1.path.ascii_only?.should be_true
    o1.size.should eq(0_i64)
    o1.e_tag.should eq(%("0xAAA2"))
    o1.last_modified.should eq(Time.utc(1994, 11, 6, 8, 49, 37))

    # Blob 2: RFC 850 date fallback
    o2 = page.objects[2]
    o2.path.should eq("rfc850-date.parquet")
    o2.size.should eq(512_i64)
    o2.last_modified.should eq(Time.utc(1994, 11, 6, 8, 49, 37))

    # Blob 3: Non-UTC RFC 3339 date fallback (+02:00 -> UTC)
    o3 = page.objects[3]
    o3.path.should eq("non-utc-rfc3339.parquet")
    o3.size.should eq(1024_i64)
    o3.last_modified.not_nil!.to_utc.should eq(Time.utc(2026, 12, 19, 6, 30, 0))

    # Blob 4: Multibyte UTF-8 without XML entities (hits SWAR non-ASCII detection path)
    o4 = page.objects[4]
    o4.path.should eq("utf8_alignment_é_ü_ñ_漢字.bin")
    o4.path.ascii_only?.should be_false
    o4.path.size.should eq("utf8_alignment_é_ü_ñ_漢字.bin".size)
    o4.size.should eq(4096_i64)
    o4.last_modified.should eq(Time.utc(2026, 12, 19, 6, 0, 0))

    # Empty <Blobs></Blobs> and empty <NextMarker></NextMarker>
    empty_open_close = ObjectStore::AzureObjectStore.parse_list_xml(%(<EnumerationResults><Blobs></Blobs><NextMarker></NextMarker></EnumerationResults>))
    empty_open_close.objects.should be_empty
    empty_open_close.prefixes.should be_empty
    empty_open_close.next_marker.should be_nil
  end

  it "matches OpenSSL::HMAC across short/long keys, whitespace folding, and stack-overflow fallback" do
    # Standard key + whitespace folding + multi-value x-ms header + mixed case
    raw_key = Base64.decode(TEST_ACCOUNT_KEY)
    headers = HTTP::Headers{
      "X-Ms-Version"   => "2023-11-03",
      "x-ms-date"      => "Sat, 19 Dec 2026 06:00:00 GMT",
      "x-ms-meta-note" => "  hello   world\tfoo  ",
      "Content-Length" => "512",
      "Content-Type"   => "application/octet-stream",
    }
    headers.add("x-ms-meta-note", "bar  baz")
    req = HTTP::Request.new("put", "/bench/part-00001.parquet", headers)
    sig = ObjectStore::AzureSharedKey.sign_with_decoded_key(req, TEST_ACCOUNT, raw_key)
    sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, TEST_ACCOUNT)
    expected = Base64.strict_encode(OpenSSL::HMAC.digest(:sha256, raw_key, sts))
    sig.should eq(expected)
    sts.should contain("x-ms-meta-note:hello world foo,bar baz\n")
    req.headers["Authorization"].should eq("SharedKey #{TEST_ACCOUNT}:#{expected}")

    # Long key (> 64 bytes, triggers RFC 2104 key hashing)
    long_key = Bytes.new(96) { |i| ((i * 7) & 0xff).to_u8 }
    long_key_b64 = Base64.strict_encode(long_key)
    req_long = HTTP::Request.new("GET", "/c/blob.bin", HTTP::Headers{
      "x-ms-date"    => "Sat, 19 Dec 2026 06:00:00 GMT",
      "x-ms-version" => "2023-11-03",
    })
    sig_long = ObjectStore::AzureSharedKey.sign(req_long, TEST_ACCOUNT, long_key_b64)
    sts_long = ObjectStore::AzureSharedKey.build_string_to_sign(req_long, TEST_ACCOUNT)
    expected_long = Base64.strict_encode(OpenSSL::HMAC.digest(:sha256, long_key, sts_long))
    sig_long.should eq(expected_long)

    # Large path exceeding 1024-byte stack buffer (heap fallback path)
    big_path = "/c/" + ("a" * 1200)
    req_big = HTTP::Request.new("PUT", big_path, HTTP::Headers{
      "Content-Length" => "10",
    })
    sig_big = ObjectStore::AzureSharedKey.sign_with_decoded_key(req_big, TEST_ACCOUNT, raw_key)
    sts_big = ObjectStore::AzureSharedKey.build_string_to_sign(req_big, TEST_ACCOUNT)
    expected_big = Base64.strict_encode(OpenSSL::HMAC.digest(:sha256, raw_key, sts_big))
    sig_big.should eq(expected_big)
    req_big.headers.has_key?("x-ms-date").should be_true
    req_big.headers.has_key?("x-ms-version").should be_true

    # Direct sign_blob_request matches sign_with_decoded_key identically
    req_direct = HTTP::Request.new("PUT", "/bench/part-00007.parquet", HTTP::Headers{
      "Content-Length" => "4103",
      "Content-Type"   => "application/octet-stream",
      "x-ms-blob-type" => "BlockBlob",
      "x-ms-date"      => "Sat, 19 Dec 2026 06:00:00 GMT",
      "x-ms-version"   => "2023-11-03",
    })
    sig_req = ObjectStore::AzureSharedKey.sign_with_decoded_key(req_direct, TEST_ACCOUNT, raw_key)
    sig_direct = ObjectStore::AzureSharedKey.sign_blob_request(
      raw_key,
      TEST_ACCOUNT,
      "PUT",
      "/bench/part-00007.parquet",
      "Sat, 19 Dec 2026 06:00:00 GMT",
      content_length: 4103_i64,
      content_type: "application/octet-stream",
      blob_type: "BlockBlob",
    )
    sig_direct.should eq(sig_req)
  end

  it "generates unique per-upload block IDs and supports single-concurrency multipart and put_opts spillover" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "uniq-blk",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
      multipart_threshold: 32_i64,
      multipart_block_size: 16_i64,
      multipart_concurrency: 1,
    )

    begin
      payload1 = Bytes.new(40, 0x41_u8)
      payload2 = Bytes.new(40, 0x42_u8)

      # Two uploads to the same blob path must use distinct block IDs
      meta1 = store.put_opts("shared.bin", payload1, ObjectStore::PutMode::Create)
      meta1.size.should eq(40_i64)
      meta1.e_tag.should_not be_nil
      first_ids = server.recorded_block_ids.dup
      first_ids.size.should eq(3)

      meta2 = store.put_opts("shared.bin", payload2, ObjectStore::PutMode.update(meta1.e_tag.not_nil!))
      meta2.size.should eq(40_i64)
      meta2.e_tag.should_not eq(meta1.e_tag)
      second_ids = server.recorded_block_ids[first_ids.size..]
      second_ids.size.should eq(3)

      (first_ids & second_ids).should be_empty
      store.get("shared.bin").should eq(payload2)
    ensure
      store.close
      server.close
    end
  end

  it "polls async Copy Blob until x-ms-copy-status is success and raises on failed" do
    server = MockAzureServer.new
    server.async_copy_polls_before_done = 2
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "async-copy",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
      base_backoff_ms: 10,
    )

    begin
      store.put("src.txt", "async-payload".to_slice)
      store.rename("src.txt", "dst.txt")
      server.copy_head_polls.should eq(2)
      store.exists?("src.txt").should be_false
      String.new(store.get("dst.txt")).should eq("async-payload")

      server.async_copy_polls_before_done = 1
      server.async_copy_final_status = "failed"
      expect_raises(ObjectStore::Error, /failed/) do
        store.copy("dst.txt", "bad.txt")
      end
    ensure
      store.close
      server.close
    end
  end

  it "encodes spaces as %20 in list query params, decodes from_uri paths, and preserves + in SharedKey" do
    server = MockAzureServer.new(
      verify_shared_key_account: TEST_ACCOUNT,
      verify_shared_key_base64: TEST_ACCOUNT_KEY,
    )
    store = ObjectStore::AzureObjectStore.from_uri(
      "az://space-c/my%20prefix/",
      account: TEST_ACCOUNT,
      account_key: TEST_ACCOUNT_KEY,
      endpoint: server.endpoint,
    )

    begin
      store.prefix.should eq("my prefix")
      store.put("sub dir/a+b.txt", "ok".to_slice)
      store.list("sub dir/").should eq(["sub dir/a+b.txt"])
      raw_q = server.last_raw_query.not_nil!
      raw_q.should contain("prefix=my%20prefix%2Fsub%20dir%2F")
      raw_q.should_not contain("+")

      # SharedKey canonicalization must not turn literal '+' into space
      req = HTTP::Request.new("GET", "/space-c?comp=list&prefix=a+b%20c&restype=container", HTTP::Headers{
        "x-ms-date"    => "Sat, 19 Dec 2026 05:00:00 GMT",
        "x-ms-version" => "2023-11-03",
      })
      sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, TEST_ACCOUNT)
      sts.should end_with("/#{TEST_ACCOUNT}/space-c\ncomp:list\nprefix:a+b c\nrestype:container")
    ensure
      store.close
      server.close
    end
  end

  it "appends SAS token to x-ms-copy-source and strips leading ?& from SAS tokens" do
    server = MockAzureServer.new(expected_sas_sig: "copySig456")
    sas_provider = ObjectStore::SasAzureCredentialsProvider.new("?&sv=2023-11-03&sig=copySig456")
    sas_provider.sas_token.should eq("sv=2023-11-03&sig=copySig456")

    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "sas-copy",
      credentials_provider: sas_provider,
      endpoint: server.endpoint,
    )

    begin
      store.put("a.txt", "sas-copy-data".to_slice)
      store.copy("a.txt", "b.txt")
      server.last_copy_source.not_nil!.should end_with("/sas-copy/a.txt?sv=2023-11-03&sig=copySig456")
      String.new(store.get("b.txt")).should eq("sas-copy-data")
    ensure
      store.close
      server.close
    end
  end

  it "reuses keep-alive connections across 404 NotFoundError responses" do
    server = MockAzureServer.new
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "ka-404",
      credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
      endpoint: server.endpoint,
    )

    begin
      store.put("seed.txt", "seed".to_slice)
      created_after_seed = store.connection_pool.created_count
      created_after_seed.should eq(1_i64)

      3.times do
        expect_raises(ObjectStore::NotFoundError) { store.get("missing.txt") }
        expect_raises(ObjectStore::NotFoundError) { store.head("missing.txt") }
      end

      String.new(store.get("seed.txt")).should eq("seed")
      store.connection_pool.created_count.should eq(created_after_seed)
    ensure
      store.close
      server.close
    end
  end

  it "invalidates credentials and retries once on HTTP 401" do
    imds_calls = Atomic(Int32).new(0)
    imds_server = HTTP::Server.new do |ctx|
      n = imds_calls.add(1) + 1
      exp = (Time.utc + 1.hour).to_unix
      ctx.response.status_code = 200
      ctx.response.content_type = "application/json"
      ctx.response.print(%({"access_token":"tok-#{n}","expires_on":"#{exp}"}))
    end
    imds_addr = imds_server.bind_tcp("127.0.0.1", 0)
    spawn { imds_server.listen }

    blob_server = MockAzureServer.new(expected_bearer: "tok-2")
    blob_server.unauthorized_on_auth_failure = true

    mi_provider = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
      endpoint: "http://127.0.0.1:#{imds_addr.port}",
    )
    store = ObjectStore::AzureObjectStore.new(
      account: TEST_ACCOUNT,
      container: "auth-401",
      credentials_provider: mi_provider,
      endpoint: blob_server.endpoint,
    )

    begin
      # First request uses tok-1 -> 401 -> invalidates -> fetches tok-2 -> succeeds
      store.put("ok.txt", "refreshed".to_slice)
      String.new(store.get("ok.txt")).should eq("refreshed")
      mi_provider.refresh_count.should eq(2_i64)
    ensure
      store.close
      blob_server.close
      imds_server.close rescue nil
    end
  end

  it "raises IO::Error when checking out from a closed AzureConnectionPool and rejects XML surrogates" do
    pool = ObjectStore::AzureConnectionPool.new(host: "127.0.0.1", port: 80)
    pool.close
    expect_raises(IO::Error, /closed/) do
      pool.checkout
    end

    # ListXmlScanner must not emit invalid UTF-16 surrogates from numeric entities
    xml = %(<EnumerationResults><Blobs><Blob><Name>a&#xD800;b.txt</Name><Properties><Content-Length>1</Content-Length></Properties></Blob></Blobs></EnumerationResults>)
    page = ObjectStore::AzureObjectStore.parse_list_xml(xml)
    page.objects.size.should eq(1)
    page.objects[0].path.should eq("a&#xD800;b.txt")
  end
end
