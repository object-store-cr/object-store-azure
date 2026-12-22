require "base64"
require "random/secure"
require "sync"
require "wait_group"
require "object-store"

module ObjectStore
  # Streaming Azure Block Blob upload implementing `ObjectStore::MultipartUpload`.
  #
  # Stages fixed-size blocks via `PUT /{container}/{blob}?comp=block&blockid=<base64>`
  # (with optional concurrent staging) and commits them atomically via
  # `PUT /{container}/{blob}?comp=blocklist` with `<BlockList><Latest>...</Latest></BlockList>`.
  # On `abort` or error, cancels in-flight staging and skips commit so the target
  # blob is never modified.
  class AzureBlockBlobUpload
    include MultipartUpload

    DEFAULT_BLOCK_SIZE = 8 * 1024 * 1024 # 8 MiB
    MAX_BLOCKS         = 50_000

    getter store : AzureObjectStore
    getter path : String
    getter block_size : Int32
    getter content_type : String
    getter concurrency : Int32
    getter upload_id : String
    getter committed_meta : ObjectMeta? = nil
    getter? closed : Bool = false
    getter? aborted : Bool = false

    @if_none_match : String?
    @if_match : String?
    @buffer : IO::Memory
    @buf_pos : Int32 = 0
    @block_ids : Array({Int32, String})
    @next_seq : Int32 = 1
    @blocks_staged = Atomic(Int32).new(0)
    @bytes_staged = Atomic(Int64).new(0_i64)
    @mutex = Sync::Mutex.new
    @slots : Channel(Nil)? = nil
    @in_flight = WaitGroup.new
    @cancelled = Atomic(Bool).new(false)
    @first_error : Exception? = nil

    def blocks_staged : Int32
      @blocks_staged.get
    end

    def initialize(
      @store : AzureObjectStore,
      @path : String,
      @block_size : Int32 = DEFAULT_BLOCK_SIZE,
      @content_type : String = "application/octet-stream",
      @concurrency : Int32 = 4,
      @if_none_match : String? = nil,
      @if_match : String? = nil,
    )
      raise ArgumentError.new("block_size must be positive, got #{@block_size}") if @block_size <= 0
      raise ArgumentError.new("concurrency must be positive, got #{@concurrency}") if @concurrency <= 0
      @upload_id = Random::Secure.hex(12)
      @buffer = IO::Memory.new
      @block_ids = Array({Int32, String}).new
      if @concurrency > 1
        slots = Channel(Nil).new(@concurrency)
        @concurrency.times { slots.send(nil) }
        @slots = slots
      end
    end

    def put_part(data : Bytes) : Nil
      raise IO::Error.new("AzureBlockBlobUpload for #{@path.inspect} is already closed") if @closed
      return if data.empty?

      if err = fetch_first_error
        raise err
      end

      while buffered_size >= @block_size
        flush_buffered_block(@block_size)
      end

      offset = 0
      remaining = data.size

      if buffered_size > 0
        rem_buf = buffered_size
        if rem_buf + remaining >= @block_size
          need = @block_size - rem_buf
          block_copy = Bytes.new(@block_size)
          @buffer.to_slice[@buf_pos, rem_buf].copy_to(block_copy[0, rem_buf])
          data[offset, need].copy_to(block_copy[rem_buf, need])
          reset_buffer
          stage_block_bytes(block_copy)
          offset += need
          remaining -= need
        else
          compact_buffer if @buf_pos >= @block_size
          @buffer.write(data[offset, remaining])
          return
        end
      end

      while remaining >= @block_size
        if @slots
          block_copy = Bytes.new(@block_size)
          data[offset, @block_size].copy_to(block_copy)
          stage_block_bytes(block_copy)
        else
          stage_block_bytes(data[offset, @block_size])
        end
        offset += @block_size
        remaining -= @block_size
      end

      if remaining > 0
        @buffer.write(data[offset, remaining])
      end
    rescue ex
      abort_silently
      raise ex
    end

    def complete : Nil
      raise IO::Error.new("AzureBlockBlobUpload for #{@path.inspect} is already closed") if @closed
      begin
        rem = buffered_size
        if rem > 0
          flush_buffered_block(rem)
        end

        wait_all_in_flight
        if err = fetch_first_error
          raise err
        end

        ordered_ids = @mutex.synchronize { @block_ids.sort_by(&.[0]).map(&.[1]) }
        if ordered_ids.empty?
          @committed_meta = @store.put_single_blob_meta(
            @path,
            Bytes.empty,
            content_type: @content_type,
            if_none_match: @if_none_match,
            if_match: @if_match,
          )
        else
          @committed_meta = @store.commit_block_list(
            @path,
            ordered_ids,
            content_type: @content_type,
            if_none_match: @if_none_match,
            if_match: @if_match,
            size: @bytes_staged.get,
          )
        end
        reset_buffer
        @closed = true
      rescue ex
        abort_silently
        raise ex
      end
    end

    def abort : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @cancelled.set(true)
      wait_all_in_flight
      reset_buffer
      @mutex.synchronize { @block_ids.clear }
    end

    private def buffered_size : Int32
      @buffer.size - @buf_pos
    end

    private def reset_buffer : Nil
      @buffer.clear
      @buf_pos = 0
    end

    private def compact_buffer : Nil
      return if @buf_pos == 0
      rem = buffered_size
      if rem <= 0
        reset_buffer
      else
        rest = Bytes.new(rem)
        @buffer.to_slice[@buf_pos, rem].copy_to(rest)
        reset_buffer
        @buffer.write(rest)
      end
    end

    private def flush_buffered_block(len : Int32) : Nil
      if @slots
        block_copy = Bytes.new(len)
        @buffer.to_slice[@buf_pos, len].copy_to(block_copy)
        @buf_pos += len
        reset_buffer if @buf_pos >= @buffer.size
        stage_block_bytes(block_copy)
      else
        slice = @buffer.to_slice[@buf_pos, len]
        stage_block_bytes(slice)
        @buf_pos += len
        reset_buffer if @buf_pos >= @buffer.size
      end
    end

    private def stage_block_bytes(block_copy : Bytes) : Nil
      if err = fetch_first_error
        raise err
      end

      seq = @next_seq
      if seq > MAX_BLOCKS
        raise Error.new("AzureBlockBlobUpload for #{@path.inspect} exceeded maximum of #{MAX_BLOCKS} blocks")
      end
      @next_seq += 1
      # Fixed-length, per-upload unique Base64 block ID (Azure requires uniform length across a blob)
      block_id = Base64.strict_encode(sprintf("%s-%012d", @upload_id, seq))
      block_len = block_copy.size.to_i64

      if slots = @slots
        slots.receive
        if err = fetch_first_error
          slots.send(nil)
          raise err
        end
        @in_flight.add(1)
        begin
          spawn do
            begin
              unless @cancelled.get
                @store.stage_block(@path, block_id, block_copy)
                @mutex.synchronize do
                  @block_ids << {seq, block_id}
                end
                @blocks_staged.add(1)
                @bytes_staged.add(block_len)
              end
            rescue ex
              @cancelled.set(true)
              @mutex.synchronize { @first_error ||= ex }
            ensure
              slots.send(nil)
              @in_flight.done
            end
          end
        rescue ex
          @in_flight.done
          slots.send(nil)
          raise ex
        end
      else
        @store.stage_block(@path, block_id, block_copy)
        @mutex.synchronize do
          @block_ids << {seq, block_id}
        end
        @blocks_staged.add(1)
        @bytes_staged.add(block_len)
      end
    end

    private def wait_all_in_flight : Nil
      @in_flight.wait
    end

    private def fetch_first_error : Exception?
      @mutex.synchronize { @first_error }
    end

    private def abort_silently : Nil
      abort
    rescue
    end
  end

  # Streaming write-only `IO` for `AzureObjectStore#open_write` that performs a
  # single BlockBlob PUT for small payloads and transparently spills to
  # `AzureBlockBlobUpload` once `single_put_threshold` is reached.
  class AzureWriteIO < IO
    getter bytes_written : Int64 = 0_i64
    getter? closed : Bool = false
    getter? aborted : Bool = false

    @store : AzureObjectStore
    @path : String
    @block_size : Int32
    @single_put_threshold : Int64
    @content_type : String
    @concurrency : Int32
    @buffer : IO::Memory
    @upload : AzureBlockBlobUpload? = nil

    def initialize(
      @store : AzureObjectStore,
      @path : String,
      @block_size : Int32 = AzureBlockBlobUpload::DEFAULT_BLOCK_SIZE,
      @single_put_threshold : Int64 = AzureObjectStore::DEFAULT_MULTIPART_THRESHOLD,
      @content_type : String = "application/octet-stream",
      @concurrency : Int32 = AzureObjectStore::DEFAULT_MULTIPART_CONCURRENCY,
    )
      @buffer = IO::Memory.new
    end

    def read(slice : Bytes) : Int32
      raise IO::Error.new("AzureWriteIO is write-only")
    end

    def write(slice : Bytes) : Nil
      check_open
      return if slice.empty?
      @bytes_written += slice.size.to_i64

      if upload = @upload
        upload.put_part(slice)
      elsif (@buffer.size.to_i64 + slice.size.to_i64) < @single_put_threshold
        @buffer.write(slice)
      else
        upload = AzureBlockBlobUpload.new(
          store: @store,
          path: @path,
          block_size: @block_size,
          content_type: @content_type,
          concurrency: @concurrency,
        )
        @upload = upload
        if @buffer.size > 0
          upload.put_part(@buffer.to_slice)
          @buffer.clear
        end
        upload.put_part(slice)
      end
    rescue ex
      abort_silently
      raise ex
    end

    def close : Nil
      return if @closed
      begin
        if upload = @upload
          upload.complete unless upload.closed?
        else
          @store.put_single_blob(@path, @buffer.to_slice, content_type: @content_type)
          @buffer.clear
        end
        @closed = true
      rescue ex
        abort_silently
        raise ex
      end
    end

    def abort : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @buffer.clear
      if upload = @upload
        upload.abort unless upload.closed?
      end
    end

    private def abort_silently : Nil
      abort
    rescue
    end
  end
end
