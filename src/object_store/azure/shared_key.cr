require "base64"
require "http"
require "openssl/hmac"
require "uri"

# Internal zero-allocation accessors for `ObjectStore::AzureSharedKey` to inspect
# raw header entries without `HTTP::Headers#each` wrapping single values in Arrays.
struct HTTP::Headers
  # :nodoc:
  def _azure_each_raw(&)
    @hash.each do |key, value|
      yield key.name, value
    end
  end

  # :nodoc:
  def _azure_set_trusted(key : HTTP::Headers::Key, value : String) : String
    @hash[key] = value
  end
end

# :nodoc:
lib LibCrypto
  struct SHA256Ctx
    h : StaticArray(UInt32, 8)
    nl : UInt32
    nh : UInt32
    data : StaticArray(UInt32, 16)
    num : UInt32
    md_len : UInt32
  end

  fun azure_sha256_init = SHA256_Init(c : Void*) : Int32
  fun azure_sha256_update = SHA256_Update(c : Void*, data : Void*, len : LibC::SizeT) : Int32
  fun azure_sha256_final = SHA256_Final(md : UInt8*, c : Void*) : Int32
end

module ObjectStore
  # Azure Storage REST API SharedKey (HMAC-SHA256) request signer implementing
  # the canonicalized headers and canonicalized resource specification for
  # `x-ms-version: 2023-11-03`.
  #
  # Supports zero-allocation stack formatting for common blob requests as well
  # as pre-hashed `PreparedKey` contexts to avoid per-request Base64 decoding
  # and HMAC ipad/opad initialization.
  #
  # ```
  # req = HTTP::Request.new("GET", "/mycontainer/hello.txt")
  # sig = ObjectStore::AzureSharedKey.sign(
  #   req,
  #   account: "myaccount",
  #   account_key_base64: ENV["AZURE_STORAGE_KEY"],
  # )
  # req.headers["Authorization"] # => "SharedKey myaccount:#{sig}"
  # ```
  module AzureSharedKey
    # Azure Storage REST API version set on signed requests (`"2023-11-03"`).
    API_VERSION = "2023-11-03"

    private B64_CHARS       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private AUTH_HEADER_KEY = HTTP::Headers::Key.new("Authorization")
    private STACK_BUF_SIZE  = 1024

    # Pre-hashed HMAC-SHA256 ipad/opad SHA-256 contexts for a storage account key.
    #
    # Immutable once constructed so it can be safely cached and shared across
    # fibers and threads with `AzureSharedKey.sign_with_prepared_key`.
    #
    # ```
    # raw_key = Base64.decode(ENV["AZURE_STORAGE_KEY"])
    # prepared = ObjectStore::AzureSharedKey::PreparedKey.new(raw_key)
    # req = HTTP::Request.new("HEAD", "/mycontainer/hello.txt")
    # ObjectStore::AzureSharedKey.sign_with_prepared_key(req, "myaccount", prepared)
    # ```
    class PreparedKey
      # Copy of the raw decoded HMAC key bytes.
      getter key : Bytes

      # Original Base64-encoded account key string, if provided at construction.
      getter base64_key : String?

      # :nodoc:
      getter ipad_ctx : LibCrypto::SHA256Ctx

      # :nodoc:
      getter opad_ctx : LibCrypto::SHA256Ctx

      # Pre-computes HMAC-SHA256 ipad and opad contexts from `raw_key`.
      def initialize(raw_key : Bytes, @base64_key : String? = nil)
        copy = Bytes.new(raw_key.size)
        raw_key.copy_to(copy)
        @key = copy

        key_block = StaticArray(UInt8, 64).new(0_u8)
        if raw_key.size > 64
          ctx = uninitialized LibCrypto::SHA256Ctx
          LibCrypto.azure_sha256_init(pointerof(ctx).as(Void*))
          LibCrypto.azure_sha256_update(pointerof(ctx).as(Void*), raw_key.to_unsafe.as(Void*), raw_key.size)
          LibCrypto.azure_sha256_final(key_block.to_unsafe, pointerof(ctx).as(Void*))
        elsif raw_key.size > 0
          key_block.to_unsafe.copy_from(raw_key.to_unsafe, raw_key.size)
        end

        ipad = uninitialized StaticArray(UInt8, 64)
        opad = uninitialized StaticArray(UInt8, 64)
        64.times do |i|
          kb = key_block[i]
          ipad[i] = kb ^ 0x36_u8
          opad[i] = kb ^ 0x5c_u8
        end

        ic = uninitialized LibCrypto::SHA256Ctx
        LibCrypto.azure_sha256_init(pointerof(ic).as(Void*))
        LibCrypto.azure_sha256_update(pointerof(ic).as(Void*), ipad.to_unsafe.as(Void*), 64)
        @ipad_ctx = ic

        oc = uninitialized LibCrypto::SHA256Ctx
        LibCrypto.azure_sha256_init(pointerof(oc).as(Void*))
        LibCrypto.azure_sha256_update(pointerof(oc).as(Void*), opad.to_unsafe.as(Void*), 64)
        @opad_ctx = oc
      end

      # Returns `true` if `raw_key` has identical bytes to `#key`.
      @[AlwaysInline]
      def matches_raw?(raw_key : Bytes) : Bool
        @key.size == raw_key.size &&
          (@key.empty? || LibC.memcmp(@key.to_unsafe, raw_key.to_unsafe, @key.size) == 0)
      end

      # Returns `true` if `b64` matches `#base64_key`.
      @[AlwaysInline]
      def matches_base64?(b64 : String) : Bool
        if bk = @base64_key
          bk.bytesize == b64.bytesize && LibC.memcmp(bk.to_unsafe, b64.to_unsafe, b64.bytesize) == 0
        else
          false
        end
      end
    end

    @@cached_key = Atomic(PreparedKey?).new(nil)

    # Signs `request` in place with `x-ms-date`, `x-ms-version`, and
    # `Authorization: SharedKey <account>:<signature>` using a Base64-encoded
    # Azure Storage account key. Returns the computed Base64 signature.
    #
    # ```
    # req = HTTP::Request.new("GET", "/container/blob.txt")
    # sig = ObjectStore::AzureSharedKey.sign(req, "myaccount", account_key_b64)
    # ```
    def self.sign(
      request : HTTP::Request,
      account : String,
      account_key_base64 : String,
      now : Time = Time.utc,
    ) : String
      pk = prepare_base64_key(account_key_base64)
      sign_with_prepared_key(request, account, pk, now: now)
    end

    # Signs `request` in place using an already-decoded raw HMAC key.
    # Returns the computed Base64 signature.
    #
    # ```
    # decoded = Base64.decode(account_key_b64)
    # req = HTTP::Request.new("GET", "/container/blob.txt")
    # sig = ObjectStore::AzureSharedKey.sign_with_decoded_key(req, "myaccount", decoded)
    # ```
    def self.sign_with_decoded_key(
      request : HTTP::Request,
      account : String,
      decoded_key : Bytes,
      now : Time = Time.utc,
    ) : String
      pk = prepare_raw_key(decoded_key)
      sign_with_prepared_key(request, account, pk, now: now)
    end

    # Computes the Base64-encoded HMAC-SHA256 signature for an arbitrary
    # canonical `string_to_sign` using `decoded_key`.
    #
    # ```
    # sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, "myaccount")
    # sig = ObjectStore::AzureSharedKey.compute_signature(decoded_key, sts)
    # ```
    def self.compute_signature(decoded_key : Bytes, string_to_sign : String) : String
      pk = prepare_raw_key(decoded_key)
      compute_signature_bytes(pk, string_to_sign.to_unsafe, string_to_sign.bytesize)
    end

    # Directly computes the Azure SharedKey Base64 signature for a blob REST
    # request without requiring an allocated `HTTP::Request` or `HTTP::Headers`.
    #
    # Produces the exact same canonical StringToSign and signature as
    # `.sign_with_decoded_key` for standard blob operations.
    #
    # ```
    # sig = ObjectStore::AzureSharedKey.sign_blob_request(
    #   decoded_key: decoded_key,
    #   account: "myaccount",
    #   method: "PUT",
    #   resource: "/mycontainer/data.bin",
    #   date: Time::Format::HTTP_DATE.format(Time.utc),
    #   content_length: 1024_i64,
    #   content_type: "application/octet-stream",
    #   blob_type: "BlockBlob",
    # )
    # ```
    def self.sign_blob_request(
      decoded_key : Bytes,
      account : String,
      method : String,
      resource : String,
      date : String,
      content_length : Int64 = 0_i64,
      content_type : String = "",
      blob_type : String? = nil,
      api_version : String = API_VERSION,
    ) : String
      pk = prepare_raw_key(decoded_key)
      stack_buf = uninitialized StaticArray(UInt8, STACK_BUF_SIZE)
      buf = stack_buf.to_unsafe
      pos = 0
      cap = STACK_BUF_SIZE

      # Fast check: no query parameters
      res_ptr = resource.to_unsafe
      res_len = resource.bytesize
      has_query = false
      qi = 0
      while qi < res_len
        if res_ptr[qi] == '?'.ord.to_u8
          has_query = qi + 1 < res_len
          res_len = qi unless has_query
          break
        end
        qi += 1
      end

      unless has_query
        # 1. Verb (uppercased)
        mlen = method.bytesize
        if pos + mlen + 16 + content_type.bytesize + date.bytesize + api_version.bytesize + (blob_type ? blob_type.bytesize + 16 : 0) + account.bytesize + res_len + 64 <= cap
          mp = method.to_unsafe
          i = 0
          while i < mlen
            b = mp[i]
            buf[pos] = (b >= 'a'.ord.to_u8 && b <= 'z'.ord.to_u8) ? (b &- 32_u8) : b
            pos += 1
            i += 1
          end
          # \n (verb) + \n (Content-Encoding) + \n (Content-Language)
          buf[pos] = '\n'.ord.to_u8
          buf[pos + 1] = '\n'.ord.to_u8
          buf[pos + 2] = '\n'.ord.to_u8
          pos += 3

          # Content-Length (empty when <= 0 per Azure spec 2015-02-21+)
          if content_length > 0_i64
            pos = write_u64_ascii(buf, pos, content_length.to_u64)
          end
          # \n (Content-Length) + \n (Content-MD5)
          buf[pos] = '\n'.ord.to_u8
          buf[pos + 1] = '\n'.ord.to_u8
          pos += 2

          # Content-Type
          ct_len = content_type.bytesize
          if ct_len > 0
            (buf + pos).copy_from(content_type.to_unsafe, ct_len)
            pos += ct_len
          end
          # \n (Content-Type) + 6 empty lines (Date, If-Modified-Since, If-Match, If-None-Match, If-Unmodified-Since, Range)
          7.times do |k|
            buf[pos + k] = '\n'.ord.to_u8
          end
          pos += 7

          # Canonicalized x-ms-* headers (alphabetical: x-ms-blob-type, x-ms-date, x-ms-version)
          if bt = blob_type
            (buf + pos).copy_from("x-ms-blob-type:".to_unsafe, 15)
            pos += 15
            pos = write_folded_bytes(buf, pos, cap, bt)
            buf[pos] = '\n'.ord.to_u8
            pos += 1
          end

          (buf + pos).copy_from("x-ms-date:".to_unsafe, 10)
          pos += 10
          pos = write_folded_bytes(buf, pos, cap, date)
          buf[pos] = '\n'.ord.to_u8
          pos += 1

          (buf + pos).copy_from("x-ms-version:".to_unsafe, 13)
          pos += 13
          pos = write_folded_bytes(buf, pos, cap, api_version)
          buf[pos] = '\n'.ord.to_u8
          pos += 1

          # CanonicalizedResource: /{account}/{path}
          buf[pos] = '/'.ord.to_u8
          pos += 1
          acct_len = account.bytesize
          (buf + pos).copy_from(account.to_unsafe, acct_len)
          pos += acct_len
          if res_len == 0 || res_ptr[0] != '/'.ord.to_u8
            buf[pos] = '/'.ord.to_u8
            pos += 1
          end
          if res_len > 0
            (buf + pos).copy_from(res_ptr, res_len)
            pos += res_len
          end

          return compute_signature_bytes(pk, buf, pos)
        end
      end

      # Fallback for query strings or very large inputs
      headers = HTTP::Headers.new
      headers["Content-Length"] = content_length.to_s if content_length > 0_i64
      headers["Content-Type"] = content_type unless content_type.empty?
      headers["x-ms-blob-type"] = blob_type if blob_type
      headers["x-ms-date"] = date
      headers["x-ms-version"] = api_version
      req = HTTP::Request.new(method, resource, headers)
      sts = build_string_to_sign_heap(req, account)
      compute_signature_bytes(pk, sts.to_unsafe, sts.bytesize)
    end

    @[AlwaysInline]
    private def self.write_u64_ascii(buf : UInt8*, pos : Int32, val : UInt64) : Int32
      tmp = uninitialized StaticArray(UInt8, 20)
      n = 0
      v = val
      while v > 0_u64
        tmp[n] = ('0'.ord.to_u8 + (v % 10_u64).to_u8)
        v //= 10_u64
        n += 1
      end
      i = n - 1
      while i >= 0
        buf[pos] = tmp[i]
        pos += 1
        i -= 1
      end
      pos
    end

    # Builds the Azure Storage SharedKey canonical `StringToSign` for `request`
    # and `account` without mutating `request`.
    #
    # Useful for debugging signature mismatches or inspecting the canonicalized
    # headers and resource string.
    #
    # ```
    # req = HTTP::Request.new("GET", "/mycontainer?restype=container&comp=list")
    # req.headers["x-ms-date"] = "Sat, 19 Dec 2026 06:00:00 GMT"
    # req.headers["x-ms-version"] = ObjectStore::AzureSharedKey::API_VERSION
    # sts = ObjectStore::AzureSharedKey.build_string_to_sign(req, "myaccount")
    # ```
    def self.build_string_to_sign(request : HTTP::Request, account : String) : String
      stack_buf = uninitialized StaticArray(UInt8, STACK_BUF_SIZE)
      written = format_string_to_sign_stack(request, account, stack_buf.to_unsafe, STACK_BUF_SIZE, ensure_ms_headers: false, now: Time.utc)
      if written >= 0
        String.new(Slice.new(stack_buf.to_unsafe, written))
      else
        build_string_to_sign_heap(request, account)
      end
    end

    @[AlwaysInline]
    private def self.prepare_raw_key(decoded_key : Bytes) : PreparedKey
      if cached = @@cached_key.get(:acquire)
        return cached if cached.matches_raw?(decoded_key)
      end
      pk = PreparedKey.new(decoded_key)
      @@cached_key.set(pk, :release)
      pk
    end

    @[AlwaysInline]
    private def self.prepare_base64_key(account_key_base64 : String) : PreparedKey
      if cached = @@cached_key.get(:acquire)
        return cached if cached.matches_base64?(account_key_base64)
      end
      decoded = Base64.decode(account_key_base64)
      pk = PreparedKey.new(decoded, account_key_base64)
      @@cached_key.set(pk, :release)
      pk
    end

    # Signs `request` in place using a pre-computed `PreparedKey` (zero Base64
    # decoding and zero ipad/opad hashing per request).
    #
    # Populates `x-ms-date` and `x-ms-version` if not already set on `request`,
    # sets `Authorization: SharedKey <account>:<signature>`, and returns the
    # Base64 signature.
    def self.sign_with_prepared_key(
      request : HTTP::Request,
      account : String,
      pk : PreparedKey,
      now : Time = Time.utc,
    ) : String
      stack_buf = uninitialized StaticArray(UInt8, STACK_BUF_SIZE)
      written = format_string_to_sign_stack(request, account, stack_buf.to_unsafe, STACK_BUF_SIZE, ensure_ms_headers: true, now: now)
      signature = if written >= 0
                    compute_signature_bytes(pk, stack_buf.to_unsafe, written)
                  else
                    unless request.headers.has_key?("x-ms-date")
                      request.headers["x-ms-date"] = Time::Format::HTTP_DATE.format(now.to_utc)
                    end
                    unless request.headers.has_key?("x-ms-version")
                      request.headers["x-ms-version"] = API_VERSION
                    end
                    sts = build_string_to_sign_heap(request, account)
                    compute_signature_bytes(pk, sts.to_unsafe, sts.bytesize)
                  end

      # Build "SharedKey #{account}:#{signature}" in a single allocation
      acct_len = account.bytesize
      sig_len = signature.bytesize
      auth_len = 10 + acct_len + 1 + sig_len
      auth_val = String.new(auth_len) do |p|
        p.copy_from("SharedKey ".to_unsafe, 10)
        (p + 10).copy_from(account.to_unsafe, acct_len)
        p[10 + acct_len] = ':'.ord.to_u8
        (p + 11 + acct_len).copy_from(signature.to_unsafe, sig_len)
        {auth_len, auth_len}
      end

      if valid_header_bytes?(account)
        request.headers._azure_set_trusted(AUTH_HEADER_KEY, auth_val)
      else
        request.headers["Authorization"] = auth_val
      end
      signature
    end

    @[AlwaysInline]
    private def self.valid_header_bytes?(str : String) : Bool
      p = str.to_unsafe
      n = str.bytesize
      i = 0
      while i < n
        b = p[i]
        return false if (b < 0x20_u8 && b != 0x09_u8) || b == 0x7f_u8
        i += 1
      end
      true
    end

    @[AlwaysInline]
    private def self.compute_signature_bytes(pk : PreparedKey, msg_ptr : UInt8*, msg_len : Int32) : String
      inner = uninitialized StaticArray(UInt8, 32)
      ctx = pk.ipad_ctx
      LibCrypto.azure_sha256_update(pointerof(ctx).as(Void*), msg_ptr.as(Void*), msg_len)
      LibCrypto.azure_sha256_final(inner.to_unsafe, pointerof(ctx).as(Void*))

      digest = uninitialized StaticArray(UInt8, 32)
      ctx = pk.opad_ctx
      LibCrypto.azure_sha256_update(pointerof(ctx).as(Void*), inner.to_unsafe.as(Void*), 32)
      LibCrypto.azure_sha256_final(digest.to_unsafe, pointerof(ctx).as(Void*))

      # Base64-encode 32 bytes directly into a 44-byte String
      String.new(44) do |out_p|
        tbl = B64_CHARS.to_unsafe
        d = digest.to_unsafe
        i = 0
        o = 0
        while i < 30
          v = (d[i].to_u32 << 16) | (d[i + 1].to_u32 << 8) | d[i + 2].to_u32
          out_p[o] = tbl[(v >> 18) & 0x3f]
          out_p[o + 1] = tbl[(v >> 12) & 0x3f]
          out_p[o + 2] = tbl[(v >> 6) & 0x3f]
          out_p[o + 3] = tbl[v & 0x3f]
          i += 3
          o += 4
        end
        v = (d[30].to_u32 << 16) | (d[31].to_u32 << 8)
        out_p[40] = tbl[(v >> 18) & 0x3f]
        out_p[41] = tbl[(v >> 12) & 0x3f]
        out_p[42] = tbl[(v >> 6) & 0x3f]
        out_p[43] = '='.ord.to_u8
        {44, 44}
      end
    end

    # Single-pass, zero-allocation stack-buffer StringToSign formatter.
    # Returns the number of bytes written, or -1 if the payload exceeds `cap`
    # or has > 16 `x-ms-*` headers / complex query parameters requiring heap fallback.
    private def self.format_string_to_sign_stack(
      request : HTTP::Request,
      account : String,
      buf : UInt8*,
      cap : Int32,
      ensure_ms_headers : Bool,
      now : Time,
    ) : Int32
      headers = request.headers
      content_encoding : String | Array(String) | Nil = nil
      content_language : String | Array(String) | Nil = nil
      content_length : String | Array(String) | Nil = nil
      content_md5 : String | Array(String) | Nil = nil
      content_type : String | Array(String) | Nil = nil
      date : String | Array(String) | Nil = nil
      if_modified_since : String | Array(String) | Nil = nil
      if_match : String | Array(String) | Nil = nil
      if_none_match : String | Array(String) | Nil = nil
      if_unmodified_since : String | Array(String) | Nil = nil
      range : String | Array(String) | Nil = nil

      has_x_ms_date = false
      has_x_ms_version = false

      ms_names = uninitialized StaticArray(String, 16)
      ms_vals = uninitialized StaticArray(String | Array(String), 16)
      ms_count = 0

      headers._azure_each_raw do |name, raw_val|
        nlen = name.bytesize
        np = name.to_unsafe
        if nlen >= 5 &&
           (np[0] | 0x20_u8) == 'x'.ord.to_u8 &&
           np[1] == '-'.ord.to_u8 &&
           (np[2] | 0x20_u8) == 'm'.ord.to_u8 &&
           (np[3] | 0x20_u8) == 's'.ord.to_u8 &&
           np[4] == '-'.ord.to_u8
          if nlen == 9 && ascii_header_eq?(np, "x-ms-date", 9)
            has_x_ms_date = true
          elsif nlen == 12 && ascii_header_eq?(np, "x-ms-version", 12)
            has_x_ms_version = true
          end
          if ms_count >= 16
            return -1
          end
          ms_names[ms_count] = name
          ms_vals[ms_count] = raw_val
          ms_count += 1
        else
          case nlen
          when 4
            date = raw_val if ascii_header_eq?(np, "date", 4)
          when 5
            range = raw_val if ascii_header_eq?(np, "range", 5)
          when 8
            if_match = raw_val if ascii_header_eq?(np, "if-match", 8)
          when 11
            content_md5 = raw_val if ascii_header_eq?(np, "content-md5", 11)
          when 12
            content_type = raw_val if ascii_header_eq?(np, "content-type", 12)
          when 13
            if_none_match = raw_val if ascii_header_eq?(np, "if-none-match", 13)
          when 14
            content_length = raw_val if ascii_header_eq?(np, "content-length", 14)
          when 16
            if ascii_header_eq?(np, "content-encoding", 16)
              content_encoding = raw_val
            elsif ascii_header_eq?(np, "content-language", 16)
              content_language = raw_val
            end
          when 17
            if_modified_since = raw_val if ascii_header_eq?(np, "if-modified-since", 17)
          when 19
            if_unmodified_since = raw_val if ascii_header_eq?(np, "if-unmodified-since", 19)
          end
        end
      end

      if ensure_ms_headers
        unless has_x_ms_date
          date_str = Time::Format::HTTP_DATE.format(now.to_utc)
          headers["x-ms-date"] = date_str
          has_x_ms_date = true
          return -1 if ms_count >= 16
          ms_names[ms_count] = "x-ms-date"
          ms_vals[ms_count] = date_str
          ms_count += 1
        end
        unless has_x_ms_version
          headers["x-ms-version"] = API_VERSION
          return -1 if ms_count >= 16
          ms_names[ms_count] = "x-ms-version"
          ms_vals[ms_count] = API_VERSION
          ms_count += 1
        end
      end

      # Check query string presence early; fall back to heap builder if query params exist
      resource = request.resource
      res_ptr = resource.to_unsafe
      res_len = resource.bytesize
      qi = 0
      while qi < res_len
        if res_ptr[qi] == '?'.ord.to_u8
          return -1 if qi + 1 < res_len
          res_len = qi
          break
        end
        qi += 1
      end

      pos = 0

      # 1. HTTP Verb (uppercased)
      method = request.method
      mlen = method.bytesize
      return -1 if pos + mlen + 1 > cap
      mp = method.to_unsafe
      i = 0
      while i < mlen
        b = mp[i]
        buf[pos] = (b >= 'a'.ord.to_u8 && b <= 'z'.ord.to_u8) ? (b &- 32_u8) : b
        pos += 1
        i += 1
      end
      buf[pos] = '\n'.ord.to_u8
      pos += 1

      # 2..12. Standard headers
      pos = write_raw_header_line(buf, pos, cap, content_encoding)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, content_language)
      return -1 if pos < 0

      # Content-Length MUST be empty when 0 (Azure SharedKey spec 2015-02-21+)
      if cl = content_length
        if cl.is_a?(String)
          unless cl.empty? || (cl.bytesize == 1 && cl.to_unsafe[0] == '0'.ord.to_u8)
            cl_len = cl.bytesize
            return -1 if pos + cl_len + 1 > cap
            (buf + pos).copy_from(cl.to_unsafe, cl_len)
            pos += cl_len
          end
          return -1 if pos + 1 > cap
          buf[pos] = '\n'.ord.to_u8
          pos += 1
        else
          # Array(String) edge case
          joined = cl.size == 1 ? cl[0] : cl.join(",")
          unless joined.empty? || joined == "0"
            jlen = joined.bytesize
            return -1 if pos + jlen + 1 > cap
            (buf + pos).copy_from(joined.to_unsafe, jlen)
            pos += jlen
          end
          return -1 if pos + 1 > cap
          buf[pos] = '\n'.ord.to_u8
          pos += 1
        end
      else
        return -1 if pos + 1 > cap
        buf[pos] = '\n'.ord.to_u8
        pos += 1
      end

      pos = write_raw_header_line(buf, pos, cap, content_md5)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, content_type)
      return -1 if pos < 0
      # Date header must be empty when x-ms-date is present
      pos = write_raw_header_line(buf, pos, cap, has_x_ms_date ? nil : date)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, if_modified_since)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, if_match)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, if_none_match)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, if_unmodified_since)
      return -1 if pos < 0
      pos = write_raw_header_line(buf, pos, cap, range)
      return -1 if pos < 0

      # 13. Canonicalized x-ms-* headers (in-place insertion sort, case-insensitive)
      if ms_count > 1
        j = 1
        while j < ms_count
          kn = ms_names[j]
          kv = ms_vals[j]
          k = j - 1
          while k >= 0 && ascii_cmp_ci(ms_names[k], kn) > 0
            ms_names[k + 1] = ms_names[k]
            ms_vals[k + 1] = ms_vals[k]
            k -= 1
          end
          ms_names[k + 1] = kn
          ms_vals[k + 1] = kv
          j += 1
        end
      end

      h_idx = 0
      while h_idx < ms_count
        hname = ms_names[h_idx]
        hnlen = hname.bytesize
        return -1 if pos + hnlen + 2 > cap
        hnp = hname.to_unsafe
        c = 0
        while c < hnlen
          b = hnp[c]
          buf[pos] = (b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8) ? (b | 0x20_u8) : b
          pos += 1
          c += 1
        end
        buf[pos] = ':'.ord.to_u8
        pos += 1

        hval = ms_vals[h_idx]
        if hval.is_a?(String)
          pos = write_folded_bytes(buf, pos, cap, hval)
          return -1 if pos < 0
        else
          hval.each_with_index do |v, vi|
            if vi > 0
              return -1 if pos + 1 > cap
              buf[pos] = ','.ord.to_u8
              pos += 1
            end
            pos = write_folded_bytes(buf, pos, cap, v)
            return -1 if pos < 0
          end
        end

        return -1 if pos + 1 > cap
        buf[pos] = '\n'.ord.to_u8
        pos += 1
        h_idx += 1
      end

      # 14. CanonicalizedResource: /{account}/{path}
      acct_len = account.bytesize
      need_slash = res_len == 0 || res_ptr[0] != '/'.ord.to_u8
      total_res = 1 + acct_len + (need_slash ? 1 : 0) + res_len
      return -1 if pos + total_res > cap
      buf[pos] = '/'.ord.to_u8
      pos += 1
      (buf + pos).copy_from(account.to_unsafe, acct_len)
      pos += acct_len
      if need_slash
        buf[pos] = '/'.ord.to_u8
        pos += 1
      end
      if res_len > 0
        (buf + pos).copy_from(res_ptr, res_len)
        pos += res_len
      end

      pos
    end

    @[AlwaysInline]
    private def self.ascii_header_eq?(p : UInt8*, expected_lower : String, len : Int32) : Bool
      ep = expected_lower.to_unsafe
      i = 0
      while i < len
        b = p[i]
        e = ep[i]
        if b != e
          # Fast ASCII lowercase + '_' -> '-' check matching HTTP::Headers::Key
          nb = if b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8
                 b | 0x20_u8
               elsif b == '_'.ord.to_u8
                 '-'.ord.to_u8
               else
                 b
               end
          return false if nb != e
        end
        i += 1
      end
      true
    end

    @[AlwaysInline]
    private def self.ascii_cmp_ci(a : String, b : String) : Int32
      ap = a.to_unsafe
      bp = b.to_unsafe
      alen = a.bytesize
      blen = b.bytesize
      n = alen < blen ? alen : blen
      i = 0
      while i < n
        ca = ap[i]
        cb = bp[i]
        if ca != cb
          ca = (ca | 0x20_u8) if ca >= 'A'.ord.to_u8 && ca <= 'Z'.ord.to_u8
          cb = (cb | 0x20_u8) if cb >= 'A'.ord.to_u8 && cb <= 'Z'.ord.to_u8
          return ca.to_i32 - cb.to_i32 if ca != cb
        end
        i += 1
      end
      alen - blen
    end

    @[AlwaysInline]
    private def self.write_raw_header_line(buf : UInt8*, pos : Int32, cap : Int32, val : String | Array(String) | Nil) : Int32
      case val
      in Nil
        return -1 if pos + 1 > cap
        buf[pos] = '\n'.ord.to_u8
        pos + 1
      in String
        vlen = val.bytesize
        return -1 if pos + vlen + 1 > cap
        (buf + pos).copy_from(val.to_unsafe, vlen) if vlen > 0
        pos += vlen
        buf[pos] = '\n'.ord.to_u8
        pos + 1
      in Array(String)
        val.each_with_index do |v, idx|
          if idx > 0
            return -1 if pos + 1 > cap
            buf[pos] = ','.ord.to_u8
            pos += 1
          end
          vlen = v.bytesize
          return -1 if pos + vlen > cap
          (buf + pos).copy_from(v.to_unsafe, vlen) if vlen > 0
          pos += vlen
        end
        return -1 if pos + 1 > cap
        buf[pos] = '\n'.ord.to_u8
        pos + 1
      end
    end

    @[AlwaysInline]
    private def self.write_folded_bytes(buf : UInt8*, pos : Int32, cap : Int32, value : String) : Int32
      p = value.to_unsafe
      s = 0
      e = value.bytesize
      while s < e && ascii_ws?(p[s])
        s += 1
      end
      while e > s && ascii_ws?(p[e - 1])
        e -= 1
      end
      len = e - s
      return pos if len == 0
      return -1 if pos + len > cap

      # Single-pass copy with inline whitespace folding
      prev_sp = false
      i = s
      while i < e
        b = p[i]
        if b > ' '.ord.to_u8
          buf[pos] = b
          pos += 1
          prev_sp = false
        elsif b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\r'.ord.to_u8 || b == '\n'.ord.to_u8
          unless prev_sp
            buf[pos] = ' '.ord.to_u8
            pos += 1
            prev_sp = true
          end
        else
          buf[pos] = b
          pos += 1
          prev_sp = false
        end
        i += 1
      end
      pos
    end

    @[AlwaysInline]
    private def self.ascii_ws?(b : UInt8) : Bool
      b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\r'.ord.to_u8 || b == '\n'.ord.to_u8
    end

    # General heap fallback for requests with query parameters, >16 `x-ms-*`
    # headers, or total canonical StringToSign exceeding `STACK_BUF_SIZE`.
    private def self.build_string_to_sign_heap(request : HTTP::Request, account : String) : String
      headers = request.headers
      verb = request.method.upcase

      content_encoding = header_value(headers, "Content-Encoding")
      content_language = header_value(headers, "Content-Language")
      raw_content_length = header_value(headers, "Content-Length")
      content_length = (raw_content_length.empty? || raw_content_length == "0") ? "" : raw_content_length
      content_md5 = header_value(headers, "Content-MD5")
      content_type = header_value(headers, "Content-Type")
      date = headers.has_key?("x-ms-date") ? "" : header_value(headers, "Date")
      if_modified_since = header_value(headers, "If-Modified-Since")
      if_match = header_value(headers, "If-Match")
      if_none_match = header_value(headers, "If-None-Match")
      if_unmodified_since = header_value(headers, "If-Unmodified-Since")
      range = header_value(headers, "Range")

      String.build(256) do |io|
        io << verb << '\n'
        io << content_encoding << '\n'
        io << content_language << '\n'
        io << content_length << '\n'
        io << content_md5 << '\n'
        io << content_type << '\n'
        io << date << '\n'
        io << if_modified_since << '\n'
        io << if_match << '\n'
        io << if_none_match << '\n'
        io << if_unmodified_since << '\n'
        io << range << '\n'
        write_canonicalized_headers(headers, io)
        write_canonicalized_resource(account, request.resource, io)
      end
    end

    private def self.header_value(headers : HTTP::Headers, name : String) : String
      headers[name]? || ""
    end

    private def self.write_canonicalized_headers(headers : HTTP::Headers, io : IO) : Nil
      ms_headers = [] of {String, String}
      headers._azure_each_raw do |name, raw_val|
        lower = name.downcase
        next unless lower.starts_with?("x-ms-")
        normalized_val = case raw_val
                         when String
                           fold_whitespace(raw_val)
                         else
                           raw_val.map { |v| fold_whitespace(v) }.join(",")
                         end
        ms_headers << {lower, normalized_val}
      end
      ms_headers.sort_by!(&.[0])
      ms_headers.each do |name, val|
        io << name << ':' << val << '\n'
      end
    end

    private def self.fold_whitespace(value : String) : String
      trimmed = value.strip
      return trimmed unless trimmed.includes?('\n') || trimmed.includes?('\r') || trimmed.includes?("  ") || trimmed.includes?('\t')
      String.build(trimmed.bytesize) do |io|
        prev_space = false
        trimmed.each_char do |ch|
          if ch == '\r' || ch == '\n' || ch == '\t' || ch == ' '
            unless prev_space
              io << ' '
              prev_space = true
            end
          else
            io << ch
            prev_space = false
          end
        end
      end
    end

    private def self.write_canonicalized_resource(account : String, resource : String, io : IO) : Nil
      q_idx = resource.index('?')
      path = q_idx ? resource[0, q_idx] : resource
      query = q_idx ? resource[(q_idx + 1)..] : nil

      io << '/' << account
      io << '/' unless path.starts_with?('/')
      io << path

      if q = query
        unless q.empty?
          grouped = Hash(String, Array(String)).new
          q.split('&') do |pair|
            next if pair.empty?
            if eq_idx = pair.index('=')
              raw_k = pair[0, eq_idx]
              raw_v = pair[(eq_idx + 1)..]
            else
              raw_k = pair
              raw_v = ""
            end
            lk = URI.decode(raw_k).downcase
            val = URI.decode(raw_v)
            if list = grouped[lk]?
              list << val
            else
              grouped[lk] = [val]
            end
          end

          sorted_keys = grouped.keys.sort!
          sorted_keys.each do |k|
            vals = grouped[k]
            vals.sort! if vals.size > 1
            io << '\n' << k << ':' << vals.join(",")
          end
        end
      end
    end
  end
end
