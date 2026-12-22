require "base64"
require "http/client"
require "json"
require "sync"
require "uri"
require "object-store"
require "./shared_key"

module ObjectStore
  # Interface for pluggable Azure Blob Storage credential providers.
  module AzureCredentialsProvider
    abstract def apply_auth(request : HTTP::Request, account : String) : Nil

    def invalidate : Nil
    end
  end

  # SharedKey HMAC-SHA256 credential provider using an Azure Storage account name
  # and Base64-encoded account access key.
  class SharedKeyAzureCredentialsProvider
    include AzureCredentialsProvider

    getter account : String
    getter account_key : String

    @decoded_key : Bytes
    @prepared_key : AzureSharedKey::PreparedKey

    def initialize(@account : String, @account_key : String)
      raise ArgumentError.new("SharedKeyAzureCredentialsProvider requires non-empty account") if @account.empty?
      raise ArgumentError.new("SharedKeyAzureCredentialsProvider requires non-empty account_key") if @account_key.empty?
      @decoded_key = Base64.decode(@account_key)
      @prepared_key = AzureSharedKey::PreparedKey.new(@decoded_key, @account_key)
    end

    def apply_auth(request : HTTP::Request, account : String) : Nil
      effective_account = @account.empty? ? account : @account
      AzureSharedKey.sign_with_prepared_key(request, effective_account, @prepared_key)
    end
  end

  # Shared Access Signature (SAS) credential provider that appends SAS query
  # parameters to each outgoing request.
  class SasAzureCredentialsProvider
    include AzureCredentialsProvider

    getter sas_token : String

    def initialize(sas_token : String)
      @sas_token = sas_token.lstrip("?&")
      raise ArgumentError.new("SasAzureCredentialsProvider requires non-empty sas_token") if @sas_token.empty?
    end

    def apply_auth(request : HTTP::Request, account : String) : Nil
      headers = request.headers
      headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
      headers["x-ms-version"] ||= AzureSharedKey::API_VERSION

      existing_query = request.query
      request.query = if existing_query && !existing_query.empty?
                        "#{existing_query}&#{@sas_token}"
                      else
                        @sas_token
                      end
    end
  end

  # Static OAuth2 Bearer token credential provider.
  class BearerAzureCredentialsProvider
    include AzureCredentialsProvider

    getter access_token : String
    getter expires_at : Time?

    def initialize(@access_token : String, @expires_at : Time? = nil)
      raise ArgumentError.new("BearerAzureCredentialsProvider requires non-empty access_token") if @access_token.empty?
    end

    def expired?(buffer : Time::Span = 60.seconds, now : Time = Time.utc) : Bool
      if exp = @expires_at
        now + buffer >= exp
      else
        false
      end
    end

    def apply_auth(request : HTTP::Request, account : String) : Nil
      headers = request.headers
      headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
      headers["x-ms-version"] ||= AzureSharedKey::API_VERSION
      headers["Authorization"] = "Bearer #{@access_token}"
    end
  end

  # Azure Instance Metadata Service (IMDS) Managed Identity OAuth2 provider.
  #
  # Fetches Bearer tokens from:
  # `GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fstorage.azure.com%2F`
  # with required header `Metadata: true`, caching tokens with thread-safe
  # proactive refresh.
  class ManagedIdentityAzureCredentialsProvider
    include AzureCredentialsProvider

    DEFAULT_ENDPOINT    = "http://169.254.169.254"
    DEFAULT_RESOURCE    = "https://storage.azure.com/"
    DEFAULT_API_VERSION = "2018-02-01"
    IMDS_MAX_RETRIES    = 3
    IMDS_BASE_BACKOFF   = 50.milliseconds

    struct TokenSnapshot
      getter access_token : String
      getter expires_at : Time?

      def initialize(@access_token : String, @expires_at : Time? = nil)
      end

      def expired?(buffer : Time::Span = 5.minutes, now : Time = Time.utc) : Bool
        if exp = @expires_at
          now + buffer >= exp
        else
          false
        end
      end
    end

    getter endpoint : String
    getter resource : String
    getter api_version : String
    getter client_id : String?
    getter identity_object_id : String?
    getter msi_res_id : String?
    getter refresh_buffer : Time::Span
    getter timeout : Time::Span

    @lock = Sync::RWLock.new
    @refresh_mutex = Sync::Mutex.new
    @refreshing = Atomic(Bool).new(false)
    @refresh_count = Atomic(Int64).new(0_i64)
    @cached : TokenSnapshot? = nil

    def refresh_count : Int64
      @refresh_count.get
    end

    def initialize(
      @endpoint : String = DEFAULT_ENDPOINT,
      @resource : String = DEFAULT_RESOURCE,
      @api_version : String = DEFAULT_API_VERSION,
      @client_id : String? = nil,
      object_id : String? = nil,
      @msi_res_id : String? = nil,
      @refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 2.seconds,
    )
      @identity_object_id = object_id
    end

    def token : TokenSnapshot
      cached = @lock.read { @cached }
      if cached && !cached.expired?(buffer: @refresh_buffer)
        return cached
      end

      # If the cached token is still valid (within proactive refresh window),
      # allow only one fiber to refresh while concurrent readers keep using it.
      if cached && !cached.expired?(buffer: Time::Span.zero)
        if @refreshing.swap(true)
          return cached
        end
        begin
          @refresh_mutex.synchronize do
            current = @lock.read { @cached }
            if current && !current.expired?(buffer: @refresh_buffer)
              return current
            end
            begin
              fresh = fetch_token
              @lock.write { @cached = fresh }
              @refresh_count.add(1_i64)
              return fresh
            rescue ex
              # Fall back to still-valid cached token on transient refresh errors
              fallback = @lock.read { @cached } || cached
              return fallback unless fallback.expired?(buffer: Time::Span.zero)
              raise ex
            end
          end
        ensure
          @refreshing.set(false)
        end
      end

      # Token is missing or hard-expired: serialize refresh without holding @lock across network I/O
      @refresh_mutex.synchronize do
        current = @lock.read { @cached }
        if current && !current.expired?(buffer: @refresh_buffer)
          return current
        end
        fresh = fetch_token
        @lock.write { @cached = fresh }
        @refresh_count.add(1_i64)
        fresh
      end
    end

    def invalidate : Nil
      @lock.write { @cached = nil }
    end

    def apply_auth(request : HTTP::Request, account : String) : Nil
      snap = token
      headers = request.headers
      headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
      headers["x-ms-version"] ||= AzureSharedKey::API_VERSION
      headers["Authorization"] = "Bearer #{snap.access_token}"
    end

    private def fetch_token : TokenSnapshot
      uri = URI.parse(@endpoint)
      host = uri.host || raise Error.new("Invalid Azure IMDS endpoint: #{@endpoint.inspect}")
      port = uri.port
      tls = uri.scheme == "https"
      base_path = uri.path.rstrip('/')

      params = URI::Params.new
      params["api-version"] = @api_version
      params["resource"] = @resource
      params["client_id"] = @client_id.not_nil! if @client_id
      params["object_id"] = @identity_object_id.not_nil! if @identity_object_id
      params["msi_res_id"] = @msi_res_id.not_nil! if @msi_res_id

      req_path = "#{base_path}/metadata/identity/oauth2/token?#{params}"
      headers = HTTP::Headers{
        "Metadata" => "true",
        "Accept"   => "application/json",
      }

      attempt = 0
      loop do
        now = Time.utc
        client = HTTP::Client.new(host, port: port, tls: tls)
        client.connect_timeout = @timeout
        client.read_timeout = @timeout
        client.write_timeout = @timeout
        begin
          resp = client.get(req_path, headers: headers)
          unless resp.success?
            if attempt < IMDS_MAX_RETRIES && imds_retriable_status?(resp.status_code)
              sleep(IMDS_BASE_BACKOFF * (1 << attempt))
              attempt += 1
              next
            end
            raise Error.new("Azure IMDS Managed Identity token request failed (#{resp.status_code}): #{resp.body}")
          end

          parsed = JSON.parse(resp.body)
          tok = parsed["access_token"]?.try(&.as_s)
          if tok.nil? || tok.empty?
            raise Error.new("Azure IMDS response missing access_token")
          end

          expires_at = if exp_on = parsed["expires_on"]?
                         unix_val = exp_on.as_i64? || exp_on.as_s?.try(&.to_i64?)
                         unix_val ? Time.unix(unix_val) : nil
                       elsif exp_in = parsed["expires_in"]?
                         secs = exp_in.as_i64? || exp_in.as_s?.try(&.to_i64?)
                         secs ? (now + secs.seconds) : nil
                       else
                         nil
                       end

          return TokenSnapshot.new(access_token: tok, expires_at: expires_at)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error
          if attempt < IMDS_MAX_RETRIES
            sleep(IMDS_BASE_BACKOFF * (1 << attempt))
            attempt += 1
            next
          end
          raise ex
        ensure
          client.close rescue nil
        end
      end
    end

    private def imds_retriable_status?(code : Int32) : Bool
      code == 404 || code == 410 || code == 429 || (code >= 500 && code <= 599)
    end
  end

  # Anonymous credential provider for public containers and Azurite emulator.
  class AnonymousAzureCredentialsProvider
    include AzureCredentialsProvider

    def apply_auth(request : HTTP::Request, account : String) : Nil
      headers = request.headers
      headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
      headers["x-ms-version"] ||= AzureSharedKey::API_VERSION
    end
  end
end
