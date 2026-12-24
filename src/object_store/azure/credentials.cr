require "base64"
require "http/client"
require "json"
require "sync"
require "uri"
require "object-store"
require "./shared_key"

module ObjectStore
  # Interface for pluggable Azure Blob Storage credential providers.
  #
  # Implementations mutate outgoing `HTTP::Request` objects in `#apply_auth` to
  # attach authentication headers or query parameters (such as SharedKey
  # HMAC-SHA256 `Authorization`, SAS query strings, or OAuth2 `Bearer` tokens)
  # along with required `x-ms-date` and `x-ms-version` headers.
  #
  # ```
  # class CustomTokenProvider
  #   include ObjectStore::AzureCredentialsProvider
  #
  #   def apply_auth(request : HTTP::Request, account : String) : Nil
  #     request.headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
  #     request.headers["x-ms-version"] ||= ObjectStore::AzureSharedKey::API_VERSION
  #     request.headers["Authorization"] = "Bearer #{fetch_custom_token}"
  #   end
  # end
  # ```
  module AzureCredentialsProvider
    # Applies authentication headers and/or query parameters to `request` for
    # the target Azure Storage `account`.
    abstract def apply_auth(request : HTTP::Request, account : String) : Nil

    # Invalidates any cached credentials so the next `#apply_auth` call fetches
    # fresh credentials. Called automatically by `AzureObjectStore` when Azure
    # Storage responds with HTTP `401 Unauthorized`.
    def invalidate : Nil
    end
  end

  # SharedKey HMAC-SHA256 credential provider using an Azure Storage account name
  # and Base64-encoded account access key.
  #
  # Decodes the account key and pre-computes HMAC-SHA256 ipad/opad contexts
  # once at initialization via `AzureSharedKey::PreparedKey` for fast,
  # thread-safe per-request signing.
  #
  # ```
  # creds = ObjectStore::SharedKeyAzureCredentialsProvider.new(
  #   account: "myaccount",
  #   account_key: ENV["AZURE_STORAGE_KEY"],
  # )
  # store = ObjectStore::AzureObjectStore.new(
  #   account: "myaccount",
  #   container: "data",
  #   credentials_provider: creds,
  # )
  # ```
  class SharedKeyAzureCredentialsProvider
    include AzureCredentialsProvider

    # Azure Storage account name used in `Authorization: SharedKey <account>:<sig>`.
    getter account : String

    # Base64-encoded Azure Storage account access key.
    getter account_key : String

    @decoded_key : Bytes
    @prepared_key : AzureSharedKey::PreparedKey

    # Creates a new SharedKey credential provider.
    #
    # Raises `ArgumentError` if `account` or `account_key` is empty, or
    # `Base64::Error` if `account_key` is not valid Base64.
    def initialize(@account : String, @account_key : String)
      raise ArgumentError.new("SharedKeyAzureCredentialsProvider requires non-empty account") if @account.empty?
      raise ArgumentError.new("SharedKeyAzureCredentialsProvider requires non-empty account_key") if @account_key.empty?
      @decoded_key = Base64.decode(@account_key)
      @prepared_key = AzureSharedKey::PreparedKey.new(@decoded_key, @account_key)
    end

    # Signs `request` in place with `x-ms-date`, `x-ms-version`, and
    # `Authorization: SharedKey <account>:<signature>`.
    def apply_auth(request : HTTP::Request, account : String) : Nil
      effective_account = @account.empty? ? account : @account
      AzureSharedKey.sign_with_prepared_key(request, effective_account, @prepared_key)
    end
  end

  # Shared Access Signature (SAS) credential provider that appends SAS query
  # parameters to each outgoing request.
  #
  # Leading `?` and `&` characters are automatically stripped from the token.
  #
  # ```
  # creds = ObjectStore::SasAzureCredentialsProvider.new(
  #   "sv=2022-11-02&ss=b&srt=co&sp=rwdlacx&se=2027-01-01T00:00:00Z&sig=..."
  # )
  # store = ObjectStore::AzureObjectStore.new(
  #   account: "myaccount",
  #   container: "data",
  #   credentials_provider: creds,
  # )
  # ```
  class SasAzureCredentialsProvider
    include AzureCredentialsProvider

    # Normalized SAS query string (without leading `?` or `&`).
    getter sas_token : String

    # Creates a new SAS credential provider from `sas_token`.
    #
    # Raises `ArgumentError` if `sas_token` is empty after stripping leading
    # `?` and `&` characters.
    def initialize(sas_token : String)
      @sas_token = sas_token.lstrip("?&")
      raise ArgumentError.new("SasAzureCredentialsProvider requires non-empty sas_token") if @sas_token.empty?
    end

    # Sets `x-ms-date` and `x-ms-version` headers (if absent) and appends
    # `#sas_token` to `request.query`.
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
  #
  # Attaches `Authorization: Bearer <access_token>` along with `x-ms-date` and
  # `x-ms-version` headers to each request.
  #
  # ```
  # creds = ObjectStore::BearerAzureCredentialsProvider.new(
  #   access_token: ENV["AZURE_STORAGE_TOKEN"],
  #   expires_at: Time.utc + 1.hour,
  # )
  # creds.expired? # => false
  # ```
  class BearerAzureCredentialsProvider
    include AzureCredentialsProvider

    # OAuth2 Bearer access token.
    getter access_token : String

    # Optional UTC expiration timestamp for `#access_token`.
    getter expires_at : Time?

    # Creates a new static Bearer token provider.
    #
    # Raises `ArgumentError` if `access_token` is empty.
    def initialize(@access_token : String, @expires_at : Time? = nil)
      raise ArgumentError.new("BearerAzureCredentialsProvider requires non-empty access_token") if @access_token.empty?
    end

    # Returns `true` if `#expires_at` is set and `now + buffer >= expires_at`.
    # Always returns `false` when `#expires_at` is `nil`.
    def expired?(buffer : Time::Span = 60.seconds, now : Time = Time.utc) : Bool
      if exp = @expires_at
        now + buffer >= exp
      else
        false
      end
    end

    # Sets `x-ms-date`, `x-ms-version`, and `Authorization: Bearer <token>` on `request`.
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
  # with the required `Metadata: true` header. Supports both system-assigned
  # and user-assigned Managed Identities (`client_id`, `object_id`, or
  # `msi_res_id`), caches tokens thread-safely, proactively refreshes them in a
  # single flight within `#refresh_buffer`, and retries transient IMDS errors
  # (HTTP 404, 410, 429, 5xx, and socket/IO errors).
  #
  # ```
  # # System-assigned Managed Identity
  # system_creds = ObjectStore::ManagedIdentityAzureCredentialsProvider.new
  #
  # # User-assigned Managed Identity by client_id
  # user_creds = ObjectStore::ManagedIdentityAzureCredentialsProvider.new(
  #   client_id: "00000000-0000-0000-0000-000000000000",
  #   refresh_buffer: 5.minutes,
  # )
  #
  # store = ObjectStore::AzureObjectStore.new(
  #   account: "myaccount",
  #   container: "data",
  #   credentials_provider: user_creds,
  # )
  # ```
  class ManagedIdentityAzureCredentialsProvider
    include AzureCredentialsProvider

    # Default Azure IMDS base URL (`"http://169.254.169.254"`).
    DEFAULT_ENDPOINT = "http://169.254.169.254"

    # Default OAuth2 resource audience for Azure Storage (`"https://storage.azure.com/"`).
    DEFAULT_RESOURCE = "https://storage.azure.com/"

    # Default IMDS API version (`"2018-02-01"`).
    DEFAULT_API_VERSION = "2018-02-01"

    # Maximum retry attempts on transient IMDS HTTP or network errors (`3`).
    IMDS_MAX_RETRIES = 3

    # Base backoff duration between IMDS retry attempts (`50.milliseconds`).
    IMDS_BASE_BACKOFF = 50.milliseconds

    # Immutable snapshot of a cached Managed Identity access token and its
    # optional expiration time.
    struct TokenSnapshot
      # Raw OAuth2 Bearer access token string.
      getter access_token : String

      # UTC expiration timestamp parsed from `expires_on` or `expires_in`, if present.
      getter expires_at : Time?

      # Creates a token snapshot with `access_token` and optional `expires_at`.
      def initialize(@access_token : String, @expires_at : Time? = nil)
      end

      # Returns `true` if `#expires_at` is set and `now + buffer >= expires_at`.
      def expired?(buffer : Time::Span = 5.minutes, now : Time = Time.utc) : Bool
        if exp = @expires_at
          now + buffer >= exp
        else
          false
        end
      end
    end

    # IMDS base URL (defaults to `DEFAULT_ENDPOINT`).
    getter endpoint : String

    # OAuth2 target resource URI (defaults to `DEFAULT_RESOURCE`).
    getter resource : String

    # IMDS API version query parameter (defaults to `DEFAULT_API_VERSION`).
    getter api_version : String

    # Optional user-assigned Managed Identity client ID (`client_id` query param).
    getter client_id : String?

    # Optional user-assigned Managed Identity Azure AD object ID (`object_id` query param).
    #
    # Passed via the `object_id:` keyword argument in `#initialize` and exposed
    # under `identity_object_id` to avoid shadowing `Reference#object_id`.
    getter identity_object_id : String?

    # Optional user-assigned Managed Identity Azure Resource Manager ID (`msi_res_id` query param).
    getter msi_res_id : String?

    # Lead time before token expiration at which proactive refresh begins.
    getter refresh_buffer : Time::Span

    # Connect/read/write HTTP timeout for IMDS requests.
    getter timeout : Time::Span

    @lock = Sync::RWLock.new
    @refresh_mutex = Sync::Mutex.new
    @refreshing = Atomic(Bool).new(false)
    @refresh_count = Atomic(Int64).new(0_i64)
    @cached : TokenSnapshot? = nil

    # Total number of successful IMDS token fetches performed by this provider.
    def refresh_count : Int64
      @refresh_count.get
    end

    # Creates a new IMDS Managed Identity credential provider.
    #
    # Specify at most one of `client_id`, `object_id`, or `msi_res_id` to select
    # a user-assigned Managed Identity; omit all three for the host's
    # system-assigned Managed Identity.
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

    # Returns a valid `TokenSnapshot`, fetching or refreshing from IMDS when
    # missing or within `#refresh_buffer` of expiry.
    #
    # When a cached token is still valid but within `#refresh_buffer`, only a
    # single fiber refreshes it while concurrent callers continue using the
    # cached token without blocking. If that proactive refresh fails
    # transiently, the still-valid cached token is returned.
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

    # Clears the cached token so the next `#token` or `#apply_auth` call forces
    # a fresh IMDS request.
    def invalidate : Nil
      @lock.write { @cached = nil }
    end

    # Acquires a cached or refreshed IMDS Bearer token and sets `x-ms-date`,
    # `x-ms-version`, and `Authorization: Bearer <token>` on `request`.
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

  # Anonymous credential provider for publicly readable containers and
  # unauthenticated Azurite emulator endpoints.
  #
  # Adds `x-ms-date` and `x-ms-version` headers without setting an
  # `Authorization` header or SAS query parameter.
  #
  # ```
  # store = ObjectStore::AzureObjectStore.new(
  #   account: "publicaccount",
  #   container: "open-data",
  #   credentials_provider: ObjectStore::AnonymousAzureCredentialsProvider.new,
  # )
  # ```
  class AnonymousAzureCredentialsProvider
    include AzureCredentialsProvider

    # Sets `x-ms-date` and `x-ms-version` headers on `request` if absent.
    def apply_auth(request : HTTP::Request, account : String) : Nil
      headers = request.headers
      headers["x-ms-date"] ||= Time::Format::HTTP_DATE.format(Time.utc)
      headers["x-ms-version"] ||= AzureSharedKey::API_VERSION
    end
  end
end
