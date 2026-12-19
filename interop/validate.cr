# Standalone live Azurite Blob Storage interoperability validation suite for `object-store-azure`.
#
# Run from `shards/object-store-azure`:
#   crystal run -Dexecution_context interop/validate.cr
#
# Optional environment overrides:
#   CONTAINER_CLI - force `docker` or `container` (auto-detected by default;
#                   falls back to local `azurite-blob` / `npx` only if no container CLI is available)
#   AZURITE_IMAGE - container image (default: mcr.microsoft.com/azure-storage/azurite:latest)

require "digest/sha256"
require "file_utils"
require "http/client"
require "socket"
require "uri"
require "../src/object-store-azure"

AZURITE_IMAGE   = ENV["AZURITE_IMAGE"]? || "mcr.microsoft.com/azure-storage/azurite:latest"
AZURITE_ACCOUNT = "devstoreaccount1"
AZURITE_KEY     = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

class ValidationRunner
  getter passed = 0
  getter failed = 0
  getter failures = [] of String

  def section(name : String, &) : Nil
    print "  [RUN ] #{name} ... "
    STDOUT.flush
    t0 = Time.instant
    begin
      yield
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @passed += 1
      puts "PASS (#{elapsed_ms}ms)"
    rescue ex
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @failed += 1
      msg = "#{name}: #{ex.class}: #{ex.message}"
      @failures << msg
      puts "FAIL (#{elapsed_ms}ms)"
      puts "         #{ex.class}: #{ex.message}"
      if bt = ex.backtrace?
        bt.first(6).each { |line| puts "           #{line}" }
      end
    end
    STDOUT.flush
  end

  def assert(cond : Bool, msg : String) : Nil
    raise "Assertion failed: #{msg}" unless cond
  end

  def assert_eq(actual, expected, msg : String = "") : Nil
    unless actual == expected
      prefix = msg.empty? ? "" : "#{msg}: "
      raise "Assertion failed: #{prefix}expected #{expected.inspect}, got #{actual.inspect}"
    end
  end
end

def run_cmd(cmd : String, args : Array(String)) : {Int32, String, String}
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = Process.run(cmd, args, output: out_io, error: err_io)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def detect_container_cli : String?
  if env_cli = ENV["CONTAINER_CLI"]?
    cli = env_cli.strip
    return cli unless cli.empty?
  end
  if Process.find_executable("docker")
    code, _, _ = run_cmd("docker", ["info"])
    return "docker" if code == 0
  end
  if Process.find_executable("container")
    code, _, _ = run_cmd("container", ["ls"])
    return "container" if code == 0
  end
  nil
end

def find_azurite_blob_command : {String, Array(String)}
  if exe = Process.find_executable("azurite-blob")
    return {exe, [] of String}
  end
  home = ENV["HOME"]? || ""
  unless home.empty?
    Dir.glob(File.join(home, ".npm", "_npx", "*", "node_modules", ".bin", "azurite-blob")).each do |cand|
      if File::Info.executable?(cand)
        return {cand, [] of String}
      end
    end
  end
  {"npx", ["-p", "azurite", "-y", "azurite-blob"]}
end

def find_free_port : Int32
  server = TCPServer.new("127.0.0.1", 0)
  port = server.local_address.port
  server.close
  port
end

def wait_for_tcp_port(host : String, port : Int32, timeout : Time::Span = 30.seconds) : Nil
  deadline = Time.instant + timeout
  last_err = "not listening"
  while Time.instant < deadline
    begin
      sock = TCPSocket.new(host, port, connect_timeout: 500.milliseconds)
      sock.close
      return
    rescue ex
      last_err = "#{ex.class}: #{ex.message}"
    end
    sleep(150.milliseconds)
  end
  raise "Timed out waiting for TCP #{host}:#{port} (last error: #{last_err})"
end

def sha256_hex(bytes : Bytes) : String
  Digest::SHA256.hexdigest(bytes)
end

def deterministic_bytes(size : Int32, seed : UInt64 = 0x9E3779B97F4A7C15_u64) : Bytes
  buf = Bytes.new(size)
  x = seed
  i = 0
  while i < size
    x ^= x >> 12
    x ^= x << 25
    x ^= x >> 27
    v = x &* 0x2545F4914F6CDD1D_u64
    8.times do |b|
      break if i >= size
      buf[i] = ((v >> (b * 8)) & 0xFF_u64).to_u8
      i += 1
    end
  end
  buf
end

cli = detect_container_cli
port = find_free_port
container_name = "querious-azure-interop-#{Process.pid}-#{Random.rand(100_000)}"
az_proc : Process? = nil
az_dir : String? = nil

puts "=== object-store-azure Live Azurite Interop Validation ==="
if cli
  puts "Container CLI : #{cli}"
  puts "Image         : #{AZURITE_IMAGE}"
else
  puts "Container CLI : none (falling back to local azurite-blob / npx)"
end
puts "Endpoint      : http://127.0.0.1:#{port}/#{AZURITE_ACCOUNT}"
STDOUT.flush

if cli
  run_cmd(cli, ["rm", "-f", container_name])
  code, out_s, err_s = run_cmd(
    cli,
    [
      "run", "-d", "--rm",
      "--name", container_name,
      "-p", "127.0.0.1:#{port}:10000",
      AZURITE_IMAGE,
      "azurite-blob",
      "--blobHost", "0.0.0.0",
      "--blobPort", "10000",
      "--skipApiVersionCheck",
    ],
  )
  unless code == 0
    STDERR.puts "Failed to start Azurite container via `#{cli}` (exit=#{code}): #{err_s} #{out_s}"
    exit 1
  end
else
  dir = File.tempname("querious_azurite_interop")
  Dir.mkdir_p(dir)
  az_dir = dir
  az_cmd, az_prefix = find_azurite_blob_command
  az_args = az_prefix + [
    "--blobHost", "127.0.0.1",
    "--blobPort", port.to_s,
    "--location", dir,
    "--skipApiVersionCheck",
    "--silent",
  ]
  az_proc = Process.new(az_cmd, az_args, output: Process::Redirect::Close, error: Process::Redirect::Close)
end

runner = ValidationRunner.new
store : ObjectStore::AzureObjectStore? = nil

begin
  wait_for_tcp_port("127.0.0.1", port, timeout: 30.seconds)

  container = "querious-azure-interop"
  endpoint = "http://127.0.0.1:#{port}/#{AZURITE_ACCOUNT}"
  creds = ObjectStore::SharedKeyAzureCredentialsProvider.new(AZURITE_ACCOUNT, AZURITE_KEY)

  # Wait until Azurite accepts SharedKey-signed container creation (container startup may briefly reset TCP)
  deadline = Time.instant + 20.seconds
  created = false
  last_err = ""
  while Time.instant < deadline
    begin
      create_headers = HTTP::Headers{
        "Host"           => "127.0.0.1:#{port}",
        "Content-Length" => "0",
      }
      create_req = HTTP::Request.new("PUT", "/#{AZURITE_ACCOUNT}/#{container}?restype=container", create_headers)
      creds.apply_auth(create_req, AZURITE_ACCOUNT)

      http = HTTP::Client.new("127.0.0.1", port: port)
      http.connect_timeout = 1.second
      http.read_timeout = 3.seconds
      begin
        resp = http.exec(create_req)
        if resp.status_code == 201 || resp.status_code == 409
          created = true
          break
        end
        last_err = "HTTP #{resp.status_code}: #{resp.body}"
      ensure
        http.close
      end
    rescue ex
      last_err = "#{ex.class}: #{ex.message}"
    end
    sleep(200.milliseconds)
  end
  raise "Failed to create Azurite container '#{container}': #{last_err}" unless created

  az = ObjectStore::AzureObjectStore.new(
    account: AZURITE_ACCOUNT,
    container: container,
    endpoint: endpoint,
    credentials_provider: creds,
    multipart_threshold: 256_i64 * 1024,
    multipart_block_size: 128_i64 * 1024,
    range_chunk_size: 16 * 1024,
    range_max_cached_chunks: 4,
  )
  store = az

  k1 = "alpha/hello.bin"
  payload1 = "querious-azure-interop-\x00\xFE\x01\x02".to_slice

  # 1. SharedKey PUT / GET / HEAD / exists? / get_if_exists
  runner.section("1. SharedKey HMAC-SHA256 PUT / GET / HEAD / exists? / get_if_exists") do
    missing = "alpha/does-not-exist.bin"
    runner.assert(!az.exists?(k1), "blob should not exist initially")
    runner.assert_eq(az.get_if_exists(missing), nil, "get_if_exists miss")

    got_not_found = false
    begin
      az.get(missing)
    rescue ObjectStore::NotFoundError
      got_not_found = true
    end
    runner.assert(got_not_found, "get on missing blob should raise NotFoundError")

    az.put(k1, payload1)
    runner.assert(az.exists?(k1), "blob exists after put")
    runner.assert_eq(az.get(k1), payload1, "get exact bytes")
    runner.assert_eq(az.get_if_exists(k1), payload1, "get_if_exists hit")
    meta = az.head(k1)
    runner.assert_eq(meta.size, payload1.size.to_i64, "head size")
    runner.assert(!meta.e_tag.nil?, "head returned ETag")
    runner.assert_eq(az.head_size(k1), payload1.size.to_i64, "head_size")
  end

  # 2. get_range & RangeReadIO (128 KiB SHA-256)
  rk = "range/blob-128k.bin"
  runner.section("2. get_range & RangeReadIO (128 KiB binary blob & SHA-256)") do
    rsize = 128 * 1024
    rpayload = deterministic_bytes(rsize, 0x2233445566778899_u64)
    rsha = sha256_hex(rpayload)
    az.put(rk, rpayload)

    runner.assert_eq(az.get_range(rk, 0_i64, 0_i64), Bytes.empty, "zero length range")
    runner.assert_eq(az.get_range(rk, 0_i64, 33_i64), rpayload[0, 33], "head range")
    runner.assert_eq(az.get_range(rk, 40_000_i64, 12_345_i64), rpayload[40_000, 12_345], "middle range")
    runner.assert_eq(az.get_range(rk, (rsize - 4096).to_i64, 4096_i64), rpayload[rsize - 4096, 4096], "tail range")
    runner.assert_eq(az.get_range(rk, (rsize + 50).to_i64, 64_i64), Bytes.empty, "past-EOF 416 range")

    az.open_read(rk) do |io|
      rio = io.as(ObjectStore::RangeReadIO)
      runner.assert_eq(rio.size, rsize.to_i64, "RangeReadIO size")

      rio.seek(-256, IO::Seek::End)
      tail = Bytes.new(256)
      rio.read_fully(tail)
      runner.assert_eq(tail, rpayload[rsize - 256, 256], "RangeReadIO tail seek")

      rio.seek(33_333, IO::Seek::Set)
      mid = Bytes.new(5_000)
      rio.read_fully(mid)
      runner.assert_eq(mid, rpayload[33_333, 5_000], "RangeReadIO mid seek")

      rio.seek(-5_000, IO::Seek::Current)
      mid2 = Bytes.new(5_000)
      rio.read_fully(mid2)
      runner.assert_eq(mid2, mid, "RangeReadIO current seek cached")
      runner.assert(rio.cache_hit_count > 0, "RangeReadIO LRU cache hit > 0")

      rio.rewind
      full = IO::Memory.new(rsize)
      buf = Bytes.new(4096)
      while (n = rio.read(buf)) > 0
        full.write(buf[0, n])
      end
      runner.assert_eq(sha256_hex(full.to_slice), rsha, "RangeReadIO full stream SHA-256")
    end
  end

  # 3. Paginated XML list & list_with_delimiter
  list_keys = [
    "tree/root1.txt",
    "tree/root2.txt",
    "tree/subA/a1.txt",
    "tree/subA/a2.txt",
    "tree/subB/b1.txt",
  ]
  runner.section("3. Paginated XML list (max_results=2) & list_with_delimiter") do
    list_keys.each { |k| az.put(k, k.to_slice) }

    all_listed = az.list("tree/", max_results: 2)
    runner.assert_eq(all_listed, list_keys.sort, "paginated list max_results=2")

    delim = az.list_with_delimiter("tree/")
    runner.assert_eq(delim.objects.map(&.path), ["tree/root1.txt", "tree/root2.txt"], "list_with_delimiter objects")
    runner.assert_eq(delim.common_prefixes, ["tree/subA/", "tree/subB/"], "list_with_delimiter common_prefixes")
  end

  # 4. Conditional writes: PutMode::Create & PutMode.update(etag)
  cas_key = "cas/etag-test.json"
  runner.section("4. put_opts(PutMode::Create) & PutMode.update(etag)") do
    v1 = %({"v":1}).to_slice
    v2 = %({"v":2}).to_slice
    v3 = %({"v":3}).to_slice

    m1 = az.put_opts(cas_key, v1, ObjectStore::PutMode::Create)
    etag1 = m1.e_tag.not_nil!

    got_create_fail = false
    begin
      az.put_opts(cas_key, v2, ObjectStore::PutMode::Create)
    rescue ObjectStore::PreconditionFailedError
      got_create_fail = true
    end
    runner.assert(got_create_fail, "duplicate put_opts(PutMode::Create) must raise PreconditionFailedError")
    runner.assert_eq(az.get(cas_key), v1, "original blob preserved after duplicate Create")

    m2 = az.put_opts(cas_key, v2, ObjectStore::PutMode.update(etag1))
    runner.assert_eq(az.get(cas_key), v2, "put_opts(PutMode.update(etag1)) updated blob")
    runner.assert(m2.e_tag != etag1, "ETag changed after update")

    got_stale_fail = false
    begin
      az.put_opts(cas_key, v3, ObjectStore::PutMode.update(etag1))
    rescue ObjectStore::PreconditionFailedError
      got_stale_fail = true
    end
    runner.assert(got_stale_fail, "stale put_opts(PutMode.update(etag1)) must raise PreconditionFailedError")
    runner.assert_eq(az.get(cas_key), v2, "v2 preserved after stale ETag update")
  end

  # 5. Block Blob multipart (put_multipart & open_write)
  mp_key = "multipart/block-blob.bin"
  ow_key = "multipart/open-write.bin"
  runner.section("5. Block Blob put_multipart & open_write (500 KiB SHA-256)") do
    mp_size = 500 * 1024
    mp_payload = deterministic_bytes(mp_size, 0xFEDCBA9876543210_u64)
    mp_sha = sha256_hex(mp_payload)

    up = az.put_multipart(mp_key)
    up.put_part(mp_payload[0, 200 * 1024])
    up.put_part(mp_payload[200 * 1024, 200 * 1024])
    up.put_part(mp_payload[400 * 1024, mp_size - 400 * 1024])
    up.complete
    runner.assert_eq(az.head_size(mp_key), mp_size.to_i64, "put_multipart Block Blob size")
    runner.assert_eq(sha256_hex(az.get(mp_key)), mp_sha, "put_multipart Block Blob SHA-256")

    az.open_write(ow_key) do |w|
      off = 0
      while off < mp_size
        chunk_len = Math.min(60_000, mp_size - off)
        w.write(mp_payload[off, chunk_len])
        off += chunk_len
      end
    end
    runner.assert_eq(az.head_size(ow_key), mp_size.to_i64, "open_write Block Blob size")
    runner.assert_eq(sha256_hex(az.get(ow_key)), mp_sha, "open_write Block Blob SHA-256")
  end

  # 6. copy, delete & delete_many
  runner.section("6. copy, delete & delete_many") do
    copy_dst = "copy/hello-copy.bin"
    az.copy(k1, copy_dst)
    runner.assert_eq(az.get(copy_dst), payload1, "copy exact bytes")

    az.delete(k1)
    runner.assert(!az.exists?(k1), "deleted blob no longer exists")
    az.delete(k1) # idempotent 404

    deleted_n = az.delete_many(list_keys + [rk, cas_key, mp_key, ow_key, copy_dst])
    runner.assert_eq(deleted_n, list_keys.size + 5, "delete_many count")
    runner.assert_eq(az.list(""), [] of String, "container empty after cleanup")
  end
ensure
  store.try(&.close)
  if cli
    run_cmd(cli, ["rm", "-f", container_name])
  end
  if proc = az_proc
    unless proc.terminated?
      proc.signal(Signal::TERM) rescue nil
      deadline = Time.instant + 3.seconds
      while !proc.terminated? && Time.instant < deadline
        sleep(50.milliseconds)
      end
      proc.signal(Signal::KILL) rescue nil unless proc.terminated?
    end
    proc.wait rescue nil
  end
  if dir = az_dir
    FileUtils.rm_rf(dir) rescue nil
  end
end

puts "=== Summary: #{runner.passed} passed, #{runner.failed} failed ==="
unless runner.failures.empty?
  runner.failures.each { |f| puts "  FAIL: #{f}" }
end
exit(runner.failed == 0 ? 0 : 1)
