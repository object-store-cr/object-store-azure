require "base64"
require "random/secure"
require "sync"
require "wait_group"
require "object-store"

module ObjectStore
  # Streaming Azure Block Blob upload implementing `ObjectStore::MultipartUpload`.
  #
  # Buffers incoming bytes from `#put_part` into fixed-size `#block_size`
  # chunks, stages each block via `PUT /{container}/{blob}?comp=block&blockid=<base64>`
  # (with up to `#concurrency` concurrent fibers), and commits them atomically
  # on `#complete` via `PUT /{container}/{blob}?comp=blocklist` with a
  # `<BlockList><Latest>...</Latest></BlockList>` XML payload.
  #
  # On `#abort` or error, cancels in-flight staging and skips commit so the
  # target blob is never created or modified (Azure automatically garbage
  # collects uncommitted staged blocks).
  #
  # ```
  # upload = store.put_multipart("exports/large.parquet")
  # begin
  #   upload.put_part(chunk_a)
  #   upload.put_part(chunk_b)
  #   upload.complete
  # rescue ex
  #   upload.abort
  #   raise ex
  # end
  # ```
  class AzureBlockBlobUpload
    include MultipartUpload

    # Default size of each staged Azure block (`8 MiB`).
    DEFAULT_BLOCK_SIZE = 8 * 1024 * 1024 # 8 MiB

    # Maximum number of blocks permitted in a single Azure Block Blob (`50,000`).
    MAX_BLOCKS = 50_000

    # Target `AzureObjectStore` executing the underlying REST requests.
    getter store : AzureObjectStore

    # Destination blob path relative to `store.prefix`.
    getter path : String

    # Size in bytes of each staged block (final block may be smaller).
    getter block_size : Int32

    # Content-Type recorded on the committed blob (`x-ms-blob-content-type`).
    getter content_type : String

    # Maximum number of concurrent `Put Block` staging fibers.
    getter concurrency : Int32

    # Unique per-upload hex identifier embedded into uniform-length Base64 block IDs.
    getter upload_id : String

    # Metadata returned by Azure after `#complete` commits the blob, or `nil` before completion.
    getter committed_meta : ObjectMeta? = nil

    # Returns `true` after `#complete` or `#abort` has finalized this upload.
    getter? closed : Bool = false

    # Returns `true` if `#abort` was called (directly or after an error).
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

    # Number of blocks that have finished staging via `Put Block`.
    def blocks_staged : Int32
      @blocks_staged.get
    end

    # Creates a new Block Blob multipart upload targeting `path` on `store`.
    #
    # Optional `if_none_match` / `if_match` headers are enforced atomically when
    # committing the block list on `#complete` (raising
    # `ObjectStore::PreconditionFailedError` if the precondition fails).
    #
    # Raises `ArgumentError` if `block_size <= 0` or `concurrency <= 0`.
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

    # Appends `data` to the upload stream, staging full `#block_size` blocks as
    # they accumulate.
    #
    # Raises `IO::Error` if the upload is already closed, or re-raises any
    # error encountered while staging blocks (aborting the upload first).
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

    # Flushes any remaining buffered bytes, waits for all in-flight block
    # uploads to finish, and commits the ordered block list atomically via
    # `Put Block List` (or writes an empty single blob if zero bytes were
    # uploaded). Sets `#committed_meta` on success.
    #
    # Raises `IO::Error` if already closed, or aborts and re-raises on error.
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

    # Cancels the upload, waits for any in-flight staging fibers to drain, and
    # discards buffered state without committing the block list. Idempotent.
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
  # single BlockBlob `PUT` for small payloads and transparently spills to
  # `AzureBlockBlobUpload` once `single_put_threshold` is reached.
  #
  # ```
  # store.open_write("exports/output.ndjson") do |io|
  #   io.puts %({"id":1})
  #   io.puts %({"id":2})
  # end
  # ```
  class AzureWriteIO < IO
    # Total number of bytes written to this stream so far.
    getter bytes_written : Int64 = 0_i64

    # Returns `true` once `#close` or `#abort` has completed.
    getter? closed : Bool = false

    # Returns `true` if `#abort` was called (directly or after an error).
    getter? aborted : Bool = false

    @store : AzureObjectStore
    @path : String
    @block_size : Int32
    @single_put_threshold : Int64
    @content_type : String
    @concurrency : Int32
    @buffer : IO::Memory
    @upload : AzureBlockBlobUpload? = nil

    # Creates a new streaming write `IO` targeting `path` on `store`.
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

    # Always raises `IO::Error` because `AzureWriteIO` is write-only.
    def read(slice : Bytes) : Int32
      raise IO::Error.new("AzureWriteIO is write-only")
    end

    # Writes `slice` to the stream, buffering in memory until
    # `single_put_threshold` is reached and then spilling transparently to an
    # `AzureBlockBlobUpload`.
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

    # Finalizes the upload: commits the underlying `AzureBlockBlobUpload` if
    # multipart mode was triggered, or executes a single BlockBlob `PUT` for
    # buffered payloads below `single_put_threshold`. Idempotent.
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

    # Aborts the write stream and any in-progress `AzureBlockBlobUpload`,
    # leaving the target blob untouched. Idempotent.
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
