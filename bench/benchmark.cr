require "base64"
require "http/headers"
require "http/request"
require "json"
require "uri"
require "../src/object-store-azure"

struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 10,
  &
) : BenchResult
  warmup.times { yield }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    yield
    samples << (Time.instant - t0).total_milliseconds
  end

  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = Math.min(samples.size - 1, ((samples.size - 1) * 0.95).ceil.to_i)
  p95_ms = samples[p95_idx]

  safe_median = median_ms > 0.0 ? median_ms : 1e-6
  ops_per_sec = 1000.0 / safe_median
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: iterations,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

def emit_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
  else
    puts "Benchmark Report: #{report.shard}"
    puts sprintf("%-36s %6s %10s %10s %10s %12s %16s %s",
      "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Ops/s", "Throughput", "Unit")
    puts "-" * 116
    report.benchmarks.each do |b|
      puts sprintf("%-36s %6d %10.3f %10.3f %10.3f %12.1f %16.1f %s",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.ops_per_sec, b.items_per_sec, b.unit)
    end
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64

# --- 1. shared_key_sign_10k_requests ---
begin
  account = "queriousprodlake"
  container = "warehouse"
  raw_key = Base64.decode(Base64.strict_encode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
  now = Time.utc(2026, 12, 19, 5, 0, 0)

  raw_paths = Array(String).new(64) do |i|
    day = (i % 28) + 1
    tenant = "tenant+#{i % 8}"
    sprintf("events/year=2026/month=12/day=%02d/tenant=%s/part-%05d.vortex", day, tenant, i)
  end
  query_strings = Array(String).new(64) do |i|
    params = URI::Params.new
    if i.even?
      params["comp"] = "block"
      params["blockid"] = Base64.strict_encode(sprintf("blk-%012d", i + 1))
    else
      params["restype"] = "container"
      params["comp"] = "list"
      params["prefix"] = "events/year=2026/month=12/day=#{sprintf("%02d", (i % 28) + 1)}/"
    end
    params.to_s
  end

  results << run_bench("shared_key_sign_10k_requests", 10_000_i64, "sigs/s", warmup: 2, iterations: 7) do
    acc = 0_i64
    10_000.times do |i|
      idx = i & 63
      encoded_path = ObjectStore::AzureObjectStore.encode_blob_path(raw_paths[idx])
      resource = "/#{container}/#{encoded_path}?#{query_strings[idx]}"

      headers = HTTP::Headers.new
      headers["Host"] = "#{account}.blob.core.windows.net"
      headers["x-ms-range"] = "bytes=0-65535" if idx.even?

      request = HTTP::Request.new("GET", resource, headers)
      ObjectStore::AzureSharedKey.sign_with_decoded_key(request, account, raw_key, now: now)
      acc += request.headers["Authorization"].bytesize.to_i64
    end
    sink &+= acc
  end
end

# --- 2. xml_list_blobs_parse_1k_keys ---
begin
  prefix = "warehouse/events/year=2026/month=12/"
  xml_body = String.build(200_000) do |io|
    io << %(<?xml version="1.0" encoding="utf-8"?>)
    io << %(<EnumerationResults ContainerName="warehouse">)
    io << %(<Prefix>#{prefix}</Prefix>)
    io << %(<Blobs>)
    1_000.times do |i|
      day = (i % 28) + 1
      key = sprintf("%sday=%02d/node-%02d/part-%08d.vortex", prefix, day, i % 16, i)
      io << %(<Blob>)
      io << %(<Name>#{key}</Name>)
      io << %(<Properties>)
      io << %(<Last-Modified>Fri, 18 Dec 2026 06:15:00 GMT</Last-Modified>)
      io << %(<Etag>"0x8DD1234567890AB"</Etag>)
      io << %(<Content-Length>#{65_536 + i * 1024}</Content-Length>)
      io << %(</Properties>)
      io << %(</Blob>)
    end
    io << %(</Blobs>)
    io << %(<NextMarker>2!100!MDAwMDk5IWV2ZW50cy9wYXJ0LTAwOTk5LnZvcnRleCE=</NextMarker>)
    io << %(</EnumerationResults>)
  end

  results << run_bench("xml_list_blobs_parse_1k_keys", 1_000_i64, "keys/s", warmup: 2, iterations: 15) do
    page = ObjectStore::AzureObjectStore.parse_list_xml(xml_body)
    raise "Expected 1000 blobs, got #{page.objects.size}" unless page.objects.size == 1_000 && page.next_marker
    sink &+= page.objects.size.to_i64 + page.next_marker.not_nil!.bytesize.to_i64
  end
end

raise "Unexpected sink" if sink == -1_i64
emit_report(BenchReport.new("object-store-azure", results), json_mode)
