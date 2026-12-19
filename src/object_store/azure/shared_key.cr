require "base64"
require "http"
require "openssl/hmac"
require "uri"

module ObjectStore
  # Azure Storage REST API SharedKey (HMAC-SHA256) request signer implementing
  # the canonicalized headers and canonicalized resource specification for
  # `x-ms-version: 2023-11-03`.
  module AzureSharedKey
    API_VERSION = "2023-11-03"

    # Signs `request` in place with `x-ms-date`, `x-ms-version`, and
    # `Authorization: SharedKey <account>:<signature>` using a Base64-encoded
    # Azure Storage account key. Returns the computed Base64 signature.
    def self.sign(
      request : HTTP::Request,
      account : String,
      account_key_base64 : String,
      now : Time = Time.utc,
    ) : String
      decoded_key = Base64.decode(account_key_base64)
      sign_with_decoded_key(request, account, decoded_key, now: now)
    end

    # Signs `request` in place using an already-decoded raw HMAC key.
    def self.sign_with_decoded_key(
      request : HTTP::Request,
      account : String,
      decoded_key : Bytes,
      now : Time = Time.utc,
    ) : String
      headers = request.headers
      unless headers.has_key?("x-ms-date")
        headers["x-ms-date"] = Time::Format::HTTP_DATE.format(now.to_utc)
      end
      unless headers.has_key?("x-ms-version")
        headers["x-ms-version"] = API_VERSION
      end

      string_to_sign = build_string_to_sign(request, account)
      signature = compute_signature(decoded_key, string_to_sign)
      headers["Authorization"] = "SharedKey #{account}:#{signature}"
      signature
    end

    # Computes the Base64-encoded HMAC-SHA256 signature for `string_to_sign`.
    def self.compute_signature(decoded_key : Bytes, string_to_sign : String) : String
      digest = OpenSSL::HMAC.digest(:sha256, decoded_key, string_to_sign)
      Base64.strict_encode(digest)
    end

    # Builds the Azure Storage SharedKey canonical StringToSign for `request`.
    def self.build_string_to_sign(request : HTTP::Request, account : String) : String
      headers = request.headers
      verb = request.method.upcase

      content_encoding = header_value(headers, "Content-Encoding")
      content_language = header_value(headers, "Content-Language")
      raw_content_length = header_value(headers, "Content-Length")
      # Per Azure SharedKey spec (2015-02-21+), Content-Length MUST be empty when 0.
      content_length = (raw_content_length.empty? || raw_content_length == "0") ? "" : raw_content_length
      content_md5 = header_value(headers, "Content-MD5")
      content_type = header_value(headers, "Content-Type")
      # Date header must be empty when x-ms-date is present.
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
      headers.each do |name, values|
        lower = name.downcase
        next unless lower.starts_with?("x-ms-")
        normalized_val = values.map { |v| fold_whitespace(v) }.join(",")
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
          URI::Params.parse(q).each do |k, v|
            lk = k.downcase
            list = grouped[lk]?
            if list
              list << v
            else
              grouped[lk] = [v]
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
