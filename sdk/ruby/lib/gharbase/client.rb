# GharBase Ruby SDK -- standard library only (net/http), zero gems.
#
# Wave 22 Task 172 of "10,000 Agents, Ek Cloud". Semantics mirror
# the Python/JS/Dart/Go SDKs against the same server contract
# (cookie session + CSRF token on every mutation, raw-body file
# upload, /api/v1/events SSE, column:op:JSON-value filters). The
# server contract is the source of truth.
#
#   require "gharbase"
#
#   gb = GharBase::Client.new("http://127.0.0.1:8765")
#   gb.login("ram@example.com", "mera-lamba-password")
#   page = gb.list_rows("grahak",
#                       filters: [["balance", "gte", 100]],
#                       sort: "-balance", limit: 50)
#   page["rows"].each { |row| puts "#{row['name']} #{row['balance']}" }
#
# Imaandaar seema: ye SDK us machine par likha gaya jahan Ruby
# maujood nahi tha, isliye Ruby code yahan run karke prove nahi
# hua. Wire shapes conformance_check.py se asli canonical server
# par prove hain; Ruby wali machine par pehla kadam
# `ruby -Ilib test/gharbase_test.rb` hai (README dekho).

require "json"
require "net/http"
require "openssl"
require "time"
require "uri"

require_relative "errors"

module GharBase
  VERSION = "0.1.0"

  TABLE_RE = /\A[a-z][a-z0-9_]{0,62}\z/
  FILTER_OPS = %w[eq ne gt gte lt lte contains search search_hi
                  in is_null].freeze
  MAX_LIMIT = 100 # server hard clamp (Task 12)

  # Audit4 M6: default cap for one buffered response body.
  DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
  # Audit4 M6: default cap for one buffered SSE line/event.
  DEFAULT_MAX_SSE_EVENT_BYTES = 1024 * 1024
  # Audit10 L7: default each_row page bound; max_pages: nil is
  # the explicit unbounded opt-out.
  DEFAULT_MAX_PAGES = 10_000
  # Audit4 M4: server SSE retry: hints are clamped into this range.
  SSE_RETRY_MIN_MS = 250
  SSE_RETRY_MAX_MS = 30_000
  COOKIE_NAME_RE = /\A[!\#\$%&'*+\-.^_`|~0-9A-Za-z]+\z/

  # Clamp a server SSE retry hint to 250..30000 ms (Audit4 M4).
  def self.clamp_sse_retry(ms)
    [[Integer(ms), SSE_RETRY_MIN_MS].max, SSE_RETRY_MAX_MS].min
  end

  # One realtime Server-Sent Event. data is parsed JSON when
  # possible, otherwise the raw text.
  Event = Struct.new(:event, :data, :id, :retry, keyword_init: true)

  # Client for one GharBase server (single origin).
  #
  # Auth is cookie + CSRF based (verified live, Task 35): setup /
  # login store the session cookie and the csrf_token from the
  # response; every mutating request sends X-CSRF-Token. logout
  # clears both. MFA accounts (Task 92): login raises
  # MfaRequiredError carrying the challenge token (no session
  # exists yet) unless mfa_code: / mfa_code_provider: completes
  # the second step in the same call; complete_mfa_login finishes
  # it manually. Pass session_token: to resume an existing session
  # (the CSRF token is then fetched lazily via /auth/me before the
  # first mutation). api_key: is sent as Authorization: Bearer on
  # table routes only (Task 33 server contract; scopes enforced,
  # other routes answer 403). logout and an MFA-required login
  # clear the API key too (Audit4 M1) -- set_api_key re-enables it.
  # base_url must be an http(s) origin (no userinfo/query/
  # fragment/path); plain http is loopback-only (M3). timeout is
  # an overall deadline for connect + headers + the whole non-SSE
  # body (M5); a timeout does NOT mean a write was not committed
  # -- check before retrying, there is no idempotency key. Bodies
  # are capped (max_response_bytes:, default 16 MiB) and one SSE
  # line/event at max_sse_event_bytes: (default 1 MiB) (M6).
  #
  # TLS certificate verification is always on for https URLs.
  # Redirects are not followed: a 3xx is surfaced as an error
  # rather than silently re-sending credentials elsewhere.
  class Client
    attr_reader :base_url, :user, :max_response_bytes,
                :max_sse_event_bytes, :session_cookie

    def initialize(base_url, timeout: 15, session_token: nil,
                   session_cookie: "gb_session", api_key: nil,
                   language: "hi",
                   max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
                   max_sse_event_bytes: DEFAULT_MAX_SSE_EVENT_BYTES)
      # Audit4 M3: origin only, http loopback-only, no userinfo
      # ever stored (so inspect/errors cannot leak it).
      @base_url, @scheme, @host = parse_base_url(base_url)
      @timeout = check_timeout(timeout)
      @max_response_bytes = check_cap(max_response_bytes,
                                      "max_response_bytes")
      @max_sse_event_bytes = check_cap(max_sse_event_bytes,
                                       "max_sse_event_bytes")
      unless session_cookie.is_a?(String) &&
             COOKIE_NAME_RE.match?(session_cookie)
        raise GharBase.validation_error(
          "session_cookie sahi cookie naam hona chahiye / " \
          "session_cookie must be a valid cookie name")
      end
      # Accept either the plain name or its __Host- variant; the
      # jar only ever stores these two names (Audit4 M2).
      @session_cookie = session_cookie.sub(/\A__Host-/, "")
      @host_session_cookie = "__Host-" + @session_cookie
      @api_key = nil
      set_api_key(api_key) unless api_key.nil? ||
                                  (api_key.is_a?(String) && api_key.empty?)
      unless language.is_a?(String) &&
             !language.match?(/[\x00-\x1f\x7f]/)
        raise GharBase.validation_error("language sahi nahi hai")
      end
      @language = language
      # name -> {value:, path:, secure:, domain:, expires_at:}
      @cookies = {}
      @csrf_token = nil
      @user = nil
      @mutex = Mutex.new
      set_session_token(session_token) unless session_token.nil?
    end

    # -- credential setters (Audit4 M1/M2) --------------------------

    # Set/replace the table-route API key; nil/"" clears it.
    def set_api_key(api_key)
      @api_key = if api_key.nil? ||
                    (api_key.is_a?(String) && api_key.empty?)
                   nil
                 else
                   check_secret_value(api_key, "api_key")
                 end
      nil
    end

    # Drop the API key: table requests send no Authorization
    # after this (also done by logout / MFA-required login).
    def clear_api_key
      @api_key = nil
      nil
    end

    # Resume/replace the session token (plain cookie, Path=/).
    # nil/"" clears both session cookie names. Values with ';'
    # or whitespace are rejected (cookie injection, M2).
    def set_session_token(token)
      if token.nil? || (token.is_a?(String) && token.empty?)
        @mutex.synchronize do
          @cookies.delete(@session_cookie)
          @cookies.delete(@host_session_cookie)
        end
        return nil
      end
      check_secret_value(token, "session_token")
      @mutex.synchronize do
        @cookies.delete(@host_session_cookie)
        @cookies[@session_cookie] = { value: token, path: "/",
                                      secure: false, domain: nil,
                                      expires_at: nil }
      end
      nil
    end

    # Current session token (for resume via session_token:), or nil
    # when logged out. Treat it like a password.
    def session_token
      @mutex.synchronize do
        prune_cookies_locked
        entry = @cookies[@host_session_cookie] ||
                @cookies[@session_cookie]
        entry && entry[:value]
      end
    end

    def inspect
      "#<GharBase::Client #{@base_url}>"
    end

    # -- auth ------------------------------------------------------

    # Public health: bare liveness {status, service} (detail is
    # admin-only); use setup_status for needs_setup.
    def health
      request_json("GET", "/api/v1/health")
    end

    # {"needs_setup" => bool} -- first admin bana hai ya nahi.
    def setup_status
      request_json("GET", "/api/v1/setup/status")
    end

    # Create the first admin (one-time token printed by the server
    # console at first start). Logs the new admin in; returns user.
    def setup(email, password, setup_token)
      data = request_json("POST", "/api/v1/setup",
                          body: { "email" => email,
                                  "password" => password,
                                  "setup_token" => setup_token })
      user_from(data)
    end

    # Log in; stores the session cookie. Returns the user hash.
    #
    # MFA accounts (Task 92): the password step alone mints NO
    # session. Without a code this raises MfaRequiredError
    # (challenge_token, expires_at; local auth state is cleared so
    # no stale session can be mistaken for this login) and the
    # caller finishes with complete_mfa_login. Or pass mfa_code:
    # (TOTP/recovery code, used only if the server asks) or
    # mfa_code_provider: -- a callable receiving a hash with
    # "challenge_token"/"expires_at"/"message_hi"/
    # "message_hinglish" and returning the code (returning nil/""
    # re-raises MfaRequiredError with the same challenge). There is
    # no bypass: a session exists only after the server accepts
    # the second step. Audit3 L2: any login attempt first drops
    # local auth state, so a failed account-switch login cannot
    # leave the old session answering me as the old user.
    def login(email, password, mfa_code: nil, mfa_code_provider: nil)
      if !mfa_code.nil? && !mfa_code_provider.nil?
        raise GharBase.validation_error(
          "mfa_code ya mfa_code_provider, dono nahi / pass one")
      end
      code = mfa_code.nil? ? nil : check_mfa_code(mfa_code)
      if !mfa_code_provider.nil? && !mfa_code_provider.respond_to?(:call)
        raise GharBase.validation_error("mfa_code_provider callable hona chahiye")
      end
      clear_auth_state
      data = request_json("POST", "/api/v1/auth/login",
                          body: { "email" => email,
                                  "password" => password })
      return user_from(data) unless data.is_a?(Hash) && data["mfa_required"]

      challenge = data["challenge_token"]
      unless challenge.is_a?(String) && !challenge.empty?
        raise ProtocolError.new(
          "Server ne mfa_required bheja par challenge_token nahi",
          status: 200)
      end
      # No session was minted; drop any stale local auth AND the
      # API key (Audit4 M1) so neither can be mistaken for this
      # pending login. One-call MFA completion does not resurrect
      # the key -- set_api_key again after MFA if wanted.
      clear_auth_state(clear_api_key: true)
      required = MfaRequiredError.new(
        "Password accepted; MFA code required.",
        code: "mfa_required", status: 200,
        message_hi: data["message_hi"],
        message_hinglish: data["message_hinglish"] ||
          "Password sahi hai. Ab authenticator app ka code dalo.",
        challenge_token: challenge,
        expires_at: data["expires_at"])
      if code.nil? && !mfa_code_provider.nil?
        provided = mfa_code_provider.call(
          { "challenge_token" => challenge,
            "expires_at" => data["expires_at"],
            "message_hi" => data["message_hi"],
            "message_hinglish" => data["message_hinglish"] })
        raise required if provided.nil? ||
                          (provided.is_a?(String) && provided.strip.empty?)

        code = check_mfa_code(provided)
      end
      raise required if code.nil?

      complete_mfa_login(challenge, code)
    end

    # Second login step (Task 92): challenge + TOTP/recovery code
    # -> session. Returns the user hash and stores the session
    # cookie/CSRF. Wrong/expired/burned challenge raises AuthError
    # (code mfa_invalid); no session is minted and local auth state
    # stays cleared. The challenge is short-lived and
    # attempt-capped server-side -- after it dies, start again
    # from login.
    def complete_mfa_login(challenge_token, code)
      unless challenge_token.is_a?(String) && !challenge_token.strip.empty?
        raise GharBase.validation_error(
          "challenge_token khali nahi ho sakta / challenge_token is required")
      end
      checked = check_mfa_code(code)
      clear_auth_state
      data = request_json("POST", "/api/v1/auth/login/mfa",
                          body: { "challenge_token" => challenge_token.strip,
                                  "code" => checked })
      user_from(data)
    end

    alias login_mfa complete_mfa_login

    # Log out server-side and drop local cookies/CSRF/user AND
    # the API key (always, even if the request fails; Audit4
    # M1). set_api_key re-enables key access.
    def logout
      begin
        request_json("POST", "/api/v1/auth/logout", body: {})
      ensure
        clear_auth_state(clear_api_key: true)
      end
      nil
    end

    # Current logged-in user hash; raises AuthError if not logged
    # in. Also refreshes the stored CSRF token.
    def me
      user_from(request_json("GET", "/api/v1/auth/me"))
    end

    # -- table admin ------------------------------------------------

    # Names of tables this user may read.
    def list_tables
      data = request_json("GET", "/api/v1/tables")
      data.is_a?(Hash) ? (data["tables"] || []) : data
    end

    # Create a table (admin). columns is an array of hashes like
    # {"name" => "balance", "type" => "int", "required" => true};
    # server column types: text/int/real/bool/datetime/json/
    # reference. Reference columns carry "references" => "<table>"
    # and optionally "on_delete" => "restrict"/"set_null"
    # (cascade does not exist).
    def create_table(name, columns)
      check_table(name)
      data = request_json("POST", "/api/v1/tables",
                          body: { "name" => name, "columns" => columns })
      data.is_a?(Hash) ? (data["table"] || data) : data
    end

    def describe_table(name)
      check_table(name)
      data = request_json("GET", "/api/v1/tables/#{name}")
      data.is_a?(Hash) ? (data["table"] || data) : data
    end

    # Admin: open/close a table. Rules: "admin"/"member"/"public".
    # Tables are deny-by-default until explicitly opened.
    def set_table_permissions(name, read_rule: nil, write_rule: nil,
                              owner_only: nil, admin_password: nil)
      check_table(name)
      body = {}
      body["read_rule"] = read_rule unless read_rule.nil?
      body["write_rule"] = write_rule unless write_rule.nil?
      body["owner_only"] = owner_only unless owner_only.nil?
      # Audit8 M1: widening needs the admin password (step-up).
      body["admin_password"] = admin_password unless admin_password.nil?
      data = request_json("PATCH", "/api/v1/tables/#{name}/permissions",
                          body: body)
      data.is_a?(Hash) ? (data["table"] || data) : data
    end

    # -- table CRUD -------------------------------------------------

    # One page: {"rows", "limit", "offset", "total", "next_cursor"}.
    #
    # Deep paging: pass the previous page's next_cursor as cursor:
    # (keyset seek, same cost at any depth) instead of a large
    # offset:. Offset still works for shallow pages.
    #
    # filters: is an array of [column, operator, value] triples
    # (or {"column"=>, "op"=>, "value"=>} hashes) with operators
    # eq/ne/gt/gte/lt/lte/contains/search/search_hi/in/is_null
    # (search = every term must appear exactly, Task 60;
    # search_hi = Hindi-samajhkar khoj -- synonyms/nukta-fold/
    # Hinglish, Task 111; exact search/contains keep nukta
    # distinctions). Each filter travels as
    # filter=column:op:<JSON value> (the server's real format,
    # Task 35) so values keep their types: Integer stays Integer,
    # Hindi text stays text, in takes an Array, is_null a boolean.
    def list_rows(table, filters: nil, sort: nil, limit: 50,
                  offset: 0, cursor: nil)
      check_table(table)
      check_pagination(limit, offset)
      if !cursor.nil? && offset != 0
        raise GharBase.validation_error(
          "offset ya cursor, dono nahi / pass either offset or cursor")
      end
      params = [["offset", offset.to_s]]
      params << ["cursor", cursor.to_s] unless cursor.nil?
      params << ["limit", limit.to_s] unless limit.nil?
      params << ["sort", sort.to_s] if sort
      (filters || []).each do |item|
        column, op, value = filter_parts(item)
        unless FILTER_OPS.include?(op)
          raise GharBase.validation_error(
            "Unknown filter operator #{op.inspect}; allowed: #{FILTER_OPS.join(' ')}")
        end
        params << ["filter", "#{column}:#{op}:#{JSON.generate(value)}"]
      end
      request_json("GET", "/api/v1/tables/#{table}/rows", params: params)
    end

    # Yield every matching row, paging automatically (keyset
    # cursor when the server provides one, offset fallback for old
    # servers). Without a block, returns an Enumerator.
    # Audit10 L7: bounded by max_pages (default 10,000 pages;
    # pass nil explicitly for unbounded) so a buggy/hostile
    # server returning ever-incrementing cursors cannot loop
    # forever; a repeating cursor also raises (Audit4 L7 parity,
    # previously missing here).
    def each_row(table, page_size: MAX_LIMIT,
                 max_pages: DEFAULT_MAX_PAGES, **kwargs)
      check_pagination(page_size, 0)
      if page_size.nil?
        raise GharBase.validation_error("page_size 1..#{MAX_LIMIT} ka Integer ho")
      end
      unless max_pages.nil? ||
             (max_pages.is_a?(Integer) && max_pages >= 1)
        raise GharBase.validation_error(
          "max_pages positive Integer ya nil hona chahiye / " \
          "max_pages must be a positive Integer or nil")
      end
      unless block_given?
        return enum_for(:each_row, table, page_size: page_size,
                        max_pages: max_pages, **kwargs)
      end

      offset = kwargs.delete(:offset) || 0
      cursor = kwargs.delete(:cursor)
      seen_cursors = {}
      seen_cursors[cursor.to_s] = true if cursor && !cursor.to_s.empty?
      pages = 0
      loop do
        if !max_pages.nil? && pages >= max_pages
          raise ProtocolError.new(
            "each_row #{max_pages} pages se aage gaya / " \
            "pagination page bound exceeded (max_pages)")
        end
        pages += 1
        page = list_rows(table, limit: page_size, offset: offset,
                                cursor: cursor, **kwargs)
        rows = page.is_a?(Hash) ? (page["rows"] || []) : []
        rows.each { |row| yield row }
        break if rows.empty?

        cursor = page.is_a?(Hash) ? page["next_cursor"] : nil
        if cursor && !cursor.to_s.empty?
          # Audit10 L7: dohraaya cursor matlab server aage nahi
          # badh raha; hamesha ke loop ki jagah saaf error do.
          if seen_cursors.key?(cursor.to_s)
            raise ProtocolError.new(
              "Server ne dohraaya next_cursor bheja; paging roki")
          end
          seen_cursors[cursor.to_s] = true
          offset = 0
          next
        end
        break if page.is_a?(Hash) && page.key?("next_cursor")

        offset += rows.length
        total = page.is_a?(Hash) ? page["total"] : nil
        break if (!total.nil? && offset >= total) || rows.length < page_size
      end
      nil
    end

    alias iter_rows each_row

    # One row by id. Another owner's row is NotFoundError, same as
    # a missing one (IDOR defence).
    def get_row(table, row_id)
      check_table(table)
      data = request_json(
        "GET", "/api/v1/tables/#{table}/rows/#{check_id(row_id, 'row id')}")
      data.is_a?(Hash) ? (data["row"] || data) : data
    end

    def insert_row(table, values)
      check_table(table)
      unless values.is_a?(Hash)
        raise GharBase.validation_error("values ek Hash hona chahiye")
      end
      data = request_json("POST", "/api/v1/tables/#{table}/rows",
                          body: values)
      data.is_a?(Hash) ? (data["row"] || data) : data
    end

    def update_row(table, row_id, values)
      check_table(table)
      unless values.is_a?(Hash) && !values.empty?
        raise GharBase.validation_error("values non-empty Hash hona chahiye")
      end
      data = request_json(
        "PATCH",
        "/api/v1/tables/#{table}/rows/#{check_id(row_id, 'row id')}",
        body: values)
      data.is_a?(Hash) ? (data["row"] || data) : data
    end

    # Delete one row. A restrict reference from another row
    # refuses with a generic error (no table/owner leak); an admin
    # force-delete path exists server-side (Task 148).
    def delete_row(table, row_id)
      check_table(table)
      request_json(
        "DELETE",
        "/api/v1/tables/#{table}/rows/#{check_id(row_id, 'row id')}")
    end

    # -- reference options / Hindi search / CSV (110/111/95/103) ----

    # Picker options for a reference column (Task 110/116):
    # {"options" => [{"id", "label"}], "total", "truncated", ...}
    # -- only rows visible to you under the target table's rules;
    # hidden columns are never searched or shown. query: is a
    # literal substring over the visible label/id; selected: pins
    # the current value first only if it is visible too. API keys
    # need read scope on this table (and, server-side, the target
    # table).
    def reference_options(table, column, query: nil, limit: 100,
                          selected: nil)
      check_table(table)
      unless column.is_a?(String) && TABLE_RE.match?(column)
        raise GharBase.validation_error("Invalid column name #{column.inspect}")
      end
      unless limit.is_a?(Integer) && limit >= 1 && limit <= 500
        raise GharBase.validation_error("limit 1..500 ka Integer ho")
      end
      unless selected.nil? ||
             (selected.is_a?(Integer) && selected >= 1)
        raise GharBase.validation_error("selected positive Integer ho")
      end
      params = [["limit", limit.to_s]]
      params << ["q", query.to_s] if query
      params << ["selected", selected.to_s] unless selected.nil?
      request_json(
        "GET", "/api/v1/tables/#{table}/reference-options/#{column}",
        params: params)
    end

    # Hindi-samajhkar khoj (Task 111): forgiving search where
    # किताब also finds पुस्तक/kitab/book and क़िला/किला fold
    # together -- only in this mode; exact search/contains keep
    # nukta distinctions. Extra keywords go to list_rows
    # (sort/limit/offset/cursor); combine with more filters via
    # filters: [[column, "search_hi", term], ...] directly.
    def search_hi(table, column, term, **kwargs)
      unless term.is_a?(String) && !term.strip.empty?
        raise GharBase.validation_error(
          "search_hi ko asal shabd chahiye / term is required")
      end
      filters = [[column, "search_hi", term]] +
                (kwargs.delete(:filters) || [])
      list_rows(table, filters: filters, **kwargs)
    end

    # CSV import dry-run (Task 95): the .csv must already be in
    # your upload jail (upload_file first). Returns the plan
    # {"headers", "mapping", "total_rows", "valid_count",
    # "errors", "error_count", "warnings", "sample", ...} --
    # nothing is written. mapping: maps CSV header -> column name
    # (or nil to ignore); omitted = exact-name suggestions.
    def preview_csv_import(table, file_id, mapping: nil)
      check_table(table)
      body = { "file_id" => file_id }
      body["mapping"] = mapping unless mapping.nil?
      data = request_json("POST", "/api/v1/tables/#{table}/import/preview",
                          body: body)
      data.is_a?(Hash) ? (data["import"] || data) : data
    end

    # Import a jailed .csv (Task 95). mode: "all_or_nothing"
    # (default: any row error imports nothing) or "skip_errors".
    # Rows belong to you; hidden columns cannot be imported.
    # Returns the plan plus imported / imported_ids.
    def import_csv(table, file_id, mapping: nil, mode: "all_or_nothing")
      check_table(table)
      unless %w[all_or_nothing skip_errors].include?(mode)
        raise GharBase.validation_error("mode all_or_nothing ya skip_errors ho")
      end
      body = { "file_id" => file_id, "mode" => mode }
      body["mapping"] = mapping unless mapping.nil?
      data = request_json("POST", "/api/v1/tables/#{table}/import",
                          body: body)
      data.is_a?(Hash) ? (data["import"] || data) : data
    end

    # Upload + import in one call. preview_only: true uploads and
    # dry-runs only. The uploaded file stays in your jail
    # afterwards. filename must end .csv.
    def import_csv_bytes(table, content, filename: "import.csv",
                         mapping: nil, mode: "all_or_nothing",
                         preview_only: false)
      record = upload_file(filename, content)
      file_id = record.is_a?(Hash) ? record["id"] : nil
      if file_id.nil? || file_id.to_s.empty?
        raise ProtocolError.new("upload response mein file id nahi aaya")
      end
      if preview_only
        preview_csv_import(table, file_id, mapping: mapping)
      else
        import_csv(table, file_id, mapping: mapping, mode: mode)
      end
    end

    # Formula-safe CSV export (Task 103). Returns
    # {"body" => String (binary), "text" => String (UTF-8),
    # "filename", "exported_rows", "total_rows", "truncated"} --
    # truncation (10,000-row / 16 MiB caps) is reported, never
    # silent. Hidden columns are never exported to members;
    # owner-only rules apply.
    def export_csv(table)
      check_table(table)
      raw, headers = request_raw("GET", "/api/v1/tables/#{table}/export.csv")
      text = raw.dup.force_encoding(Encoding::UTF_8)
      text = text.sub(/\A\uFEFF/, "")
      match = /filename="([^"]+)"/.match(headers["content-disposition"].to_s)
      {
        "body" => raw,
        "text" => text,
        "filename" => match ? match[1] : "#{table}.csv",
        "exported_rows" => int_header(headers, "x-gharbase-exported-rows"),
        "total_rows" => int_header(headers, "x-gharbase-total-rows"),
        "truncated" => headers["x-gharbase-truncated"].to_s.downcase == "true"
      }
    end

    # -- webhooks admin (Task 117; admin session only) --------------

    # {"webhooks" => [...], "counts" => {...}} -- secrets and
    # payloads are never listed. Admin session only; API keys
    # cannot manage webhooks.
    def list_webhooks
      request_json("GET", "/api/v1/webhooks")
    end

    # Create a webhook endpoint (admin). url must be public HTTPS
    # (SSRF rules server-side). Returns {"webhook",
    # "signing_secret", "warning_*"} -- the secret is shown
    # exactly once; copy it now, never log it. Payloads carry only
    # id + configured fields; hidden columns never leave, even if
    # configured.
    def create_webhook(name, url, events: nil, tables: nil, fields: nil,
                       admin_password: nil)
      body = { "name" => name, "url" => url }
      body["events"] = events unless events.nil?
      body["tables"] = tables unless tables.nil?
      body["fields"] = fields unless fields.nil?
      # Audit8 M1: creating an exfil endpoint needs step-up.
      body["admin_password"] = admin_password unless admin_password.nil?
      request_json("POST", "/api/v1/webhooks", body: body)
    end

    # {"webhook", "deliveries"} for one endpoint (admin).
    def get_webhook(webhook_id)
      request_json("GET", "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}")
    end

    # Patch name/url/events/tables/fields/enabled (admin). Unknown
    # keys are refused client-side. Returns the endpoint.
    def update_webhook(webhook_id, changes)
      allowed = %w[name url events tables fields enabled admin_password]
      keys = changes.is_a?(Hash) ? changes.keys.map(&:to_s) : []
      unknown = keys - allowed
      if !changes.is_a?(Hash) || changes.empty? || !unknown.empty?
        raise GharBase.validation_error(
          "update_webhook keys #{allowed.join(' ')} mein se hon; galat: #{unknown.join(' ')}")
      end
      body = {}
      changes.each { |k, v| body[k.to_s] = v }
      data = request_json(
        "PATCH", "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}",
        body: body)
      data.is_a?(Hash) ? (data["webhook"] || data) : data
    end

    # Audit9 L6: step-up required (admin_password).
    def delete_webhook(webhook_id, admin_password: nil)
      body = {}
      body["admin_password"] = admin_password unless admin_password.nil?
      request_json(
        "DELETE", "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}",
        body: body)
    end

    # New signing secret, shown once; the old one stops
    # immediately. Returns {"webhook", "signing_secret", ...}.
    def rotate_webhook_secret(webhook_id, admin_password: nil)
      body = {}
      body["admin_password"] = admin_password unless admin_password.nil?
      request_json(
        "POST",
        "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}/rotate-secret",
        body: body)
    end

    # Enqueue a test delivery and make one bounded attempt now;
    # returns {"delivery" => {...}} (failures stay queued). On an
    # enabled endpoint this is a real delivery attempt to the
    # configured URL.
    def test_webhook(webhook_id, admin_password: nil)
      body = {}
      body["admin_password"] = admin_password unless admin_password.nil?
      request_json(
        "POST",
        "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}/test",
        body: body)
    end

    # -- files --------------------------------------------------------

    # Server extension allowlist (storage.py); checked client-side
    # so the error is clear before uploading bytes.
    ALLOWED_EXTS = %w[.png .jpg .jpeg .gif .webp .pdf .txt .csv
                      .md .zip .docx .xlsx].freeze

    # Upload one file; returns the file record {"id", ...}.
    # content is a String of raw bytes or an IO responding to
    # #read. Wire format (server contract, Task 35): raw bytes as
    # the body of POST /api/v1/files?filename=<name> -- NOT
    # multipart. The server re-checks extension + magic bytes and
    # quotas; the filename extension must be in the allowlist
    # (png/jpg/gif/webp/pdf/txt/csv/md/zip/docx/xlsx).
    def upload_file(filename, content)
      bytes = content.respond_to?(:read) ? (content.read || "") : content
      unless bytes.is_a?(String)
        raise GharBase.validation_error(
          "content String (bytes) ya IO hona chahiye")
      end
      safe_name = filename.to_s.gsub(/[\r\n"\\\/]/, "_").strip
      ext = File.extname(safe_name).downcase
      unless ALLOWED_EXTS.include?(ext)
        raise GharBase.validation_error(
          "filename extension #{ext.empty? ? '(none)' : ext} allowed nahi hai; " \
          "chalega: #{ALLOWED_EXTS.join(' ')}")
      end
      raw, _headers = request_raw(
        "POST", "/api/v1/files",
        params: [["filename", safe_name]],
        raw_body: bytes,
        content_type: "application/octet-stream")
      payload = parse_envelope(raw, 200)
      data = payload["data"] || {}
      data.is_a?(Hash) ? (data["file"] || data) : data
    end

    # Upload a local file; filename defaults to the path's base
    # name.
    def upload_file_from_path(path, filename: nil,
                              max_upload_bytes: 10 * 1024 * 1024)
      # Audit9 platform L7: size cap BEFORE reading the whole
      # file (server per-file default 10 MiB); bounded read.
      if File.size(path.to_s) > max_upload_bytes
        raise GharBase.validation_error(
          "File bahut badi hai (>#{max_upload_bytes} bytes) / " \
          "upload exceeds the #{max_upload_bytes}-byte cap")
      end
      bytes = File.open(path.to_s, "rb") do |fh|
        fh.read(max_upload_bytes + 1) || "".b
      end
      if bytes.bytesize > max_upload_bytes
        raise GharBase.validation_error(
          "File bahut badi hai (>#{max_upload_bytes} bytes) / " \
          "upload exceeds the #{max_upload_bytes}-byte cap")
      end
      upload_file(filename || File.basename(path.to_s), bytes)
    end

    # {"files" => [...], "limit", "offset", "total"}.
    #
    # Server gap (Task 35): the server returns only files -- no
    # total. limit/offset echo the request; total is nil until
    # the server sends it (never faked).
    def list_files(limit: 50, offset: 0)
      check_pagination(limit, offset)
      params = [["offset", offset.to_s]]
      params << ["limit", limit.to_s] unless limit.nil?
      data = request_json("GET", "/api/v1/files", params: params)
      if data.is_a?(Hash)
        data["limit"] = limit unless data.key?("limit")
        data["offset"] = offset unless data.key?("offset")
        data["total"] = nil unless data.key?("total")
      end
      data
    end

    # Raw bytes of one file (binary String, not an envelope).
    def download_file(file_id)
      raw, _headers = request_raw(
        "GET", "/api/v1/files/#{check_id(file_id, 'file id')}")
      raw
    end

    # Download into dest path (mode 0600, via temp file + rename
    # so a failed/over-cap download never truncates dest);
    # returns the path. Bodies over max_response_bytes: (default
    # 16 MiB) are refused (Audit4 M6).
    def download_to(file_id, dest)
      content = download_file(file_id)
      tmp = "#{dest}.tmp-#{Process.pid}"
      begin
        File.open(tmp, "wb", 0o600) { |f| f.write(content) }
        File.rename(tmp, dest.to_s)
      ensure
        File.delete(tmp) if File.exist?(tmp)
      end
      dest.to_s
    end

    # Delete one of my files; returns {"deleted" => true, "id"}.
    def delete_file(file_id)
      request_json("DELETE", "/api/v1/files/#{check_id(file_id, 'file id')}")
    end

    # -- realtime (SSE) -----------------------------------------------

    # Stream realtime Events from GET /api/v1/events?table=<table>
    # (server contract, Task 35; table is required -- the server
    # has no all-tables stream). Events are row.created /
    # row.updated / row.deleted with data = {"table", "row"}.
    # Heartbeat comment frames are skipped. This blocks until the
    # server closes the stream or the block raises/breaks;
    # timeout: bounds connect/headers and each read (nil = stream
    # is long-lived, the default). One SSE line/event is capped
    # at max_sse_event_bytes: (default 1 MiB, Audit4 M6) and
    # retry: hints are clamped 250..30000 ms (M4). Without a
    # block, returns an Enumerator -- note it still opens the
    # connection only when enumerated.
    def subscribe(table, timeout: nil)
      check_table(table)
      timeout = check_timeout(timeout) unless timeout.nil?
      unless block_given?
        return enum_for(:subscribe, table, timeout: timeout)
      end

      @sse_name = "message"
      @sse_data = []
      @sse_id = nil
      @sse_retry = nil
      @sse_bytes = 0
      uri = build_uri("/api/v1/events", [["table", table]])
      request = Net::HTTP::Get.new(uri)
      apply_headers(request, "/api/v1/events",
                    "Accept" => "text/event-stream")
      begin
        http_for(uri, timeout: timeout).request(request) do |response|
          status = response.code.to_i
          if status >= 300 && status < 400
            raise ProtocolError.new(
              "server sent a redirect; refused for safety",
              code: "redirect_refused", status: status,
              message_hinglish:
                "Server ne redirect bheja; suraksha ke liye roka gaya.")
          end
          store_cookies(response, status)
          if status >= 400
            raw = "".b
            response.read_body do |chunk|
              raw << chunk.b
              break if raw.bytesize > @max_response_bytes
            end
            raise envelope_error(status, raw, response)
          end
          buffer = "".b
          pos = 0 # Audit9 platform L6: offset, not slice!-per-
          # line (quadratic on tiny lines)
          response.read_body do |chunk|
            buffer << chunk.b
            if buffer.bytesize - pos > @max_sse_event_bytes &&
               !buffer.index("\n", pos)
              raise ProtocolError.new(
                "SSE line #{@max_sse_event_bytes} bytes se badi " \
                "hai / SSE line exceeds max_sse_event_bytes cap",
                code: "sse_event_too_large", status: status)
            end
            while (index = buffer.index("\n", pos))
              line = buffer[pos..index]
                     .force_encoding(Encoding::UTF_8)
                     .sub(/\r?\n\z/, "")
              pos = index + 1
              if line.bytesize > @max_sse_event_bytes
                raise ProtocolError.new(
                  "SSE line #{@max_sse_event_bytes} bytes se badi " \
                  "hai / SSE line exceeds max_sse_event_bytes cap",
                  code: "sse_event_too_large", status: status)
              end
              event = sse_feed(line)
              yield event if event
            end
            if pos > 0
              buffer = buffer[pos..] || "".b
              pos = 0
            end
          end
        end
      rescue NetworkError, Error
        raise
      rescue StandardError => e
        raise network_error(e)
      end
      nil
    end

    private

    # -- validation helpers -------------------------------------------

    def check_table(table)
      unless table.is_a?(String) && TABLE_RE.match?(table)
        raise GharBase.validation_error(
          "Invalid table name #{table.inspect}: must match ^[a-z][a-z0-9_]{0,62}$")
      end
      table
    end

    def check_id(value, what)
      text = value.to_s.strip
      if text.empty? || text.include?("/") || text.include?("\\") ||
         text == "." || text == ".."
        raise GharBase.validation_error("Invalid #{what}: #{value.inspect}")
      end
      URI.encode_www_form_component(text).gsub("+", "%20")
    end

    def check_pagination(limit, offset)
      unless limit.nil? ||
             (limit.is_a?(Integer) && limit >= 1 && limit <= MAX_LIMIT)
        raise GharBase.validation_error(
          "limit 1..#{MAX_LIMIT} ka Integer ho, mila #{limit.inspect}")
      end
      unless offset.is_a?(Integer) && offset >= 0
        raise GharBase.validation_error(
          "offset non-negative Integer ho, mila #{offset.inspect}")
      end
    end

    def check_mfa_code(code)
      code = format("%06d", code) if code.is_a?(Integer)
      unless code.is_a?(String) && !code.strip.empty?
        raise GharBase.validation_error(
          "MFA code khali nahi ho sakta / MFA code is required")
      end
      code.strip
    end

    def check_cap(value, name)
      unless value.is_a?(Integer) && value >= 1
        raise GharBase.validation_error(
          "#{name} positive int (bytes) hona chahiye / " \
          "#{name} must be a positive integer byte cap")
      end
      value
    end

    def check_timeout(value, name = "timeout")
      unless value.is_a?(Numeric) && !value.is_a?(Complex) &&
             value.finite? && value.positive?
        raise GharBase.validation_error(
          "#{name} positive number hona chahiye / " \
          "#{name} must be a positive finite number of seconds")
      end
      value.to_f
    end

    # Loopback per Audit4 M3: localhost, 127.0.0.0/8, ::1.
    def loopback_host?(hostname)
      # Ruby URI#host keeps IPv6 brackets ("[::1]"); strip them
      # (JS/PHP SDKs do the same) before comparing.
      host = hostname.to_s.strip.downcase.sub(/\.\z/, "")
                     .sub(/\A\[(.*)\]\z/, '\1')
      return true if host == "localhost" || host == "::1" ||
                     host == "0:0:0:0:0:0:0:1"

      parts = host.split(".")
      parts.length == 4 && parts[0] == "127" &&
        parts.all? { |p| p.match?(/\A\d{1,3}\z/) && p.to_i <= 255 }
    end

    # Validate base_url (Audit4 M3); return [origin, scheme, host].
    # Must be an http(s) ORIGIN: host present, no userinfo, no
    # query, no fragment, path empty or "/" only. Plain http is
    # refused for non-loopback hosts. Errors never echo the raw
    # value, so userinfo can never leak into logs/inspect.
    # Audit37 platform L2: registrable-label TLD-variant
    # matching (fake-TLD final labels, DDNS/tunnel/VPN
    # registrable labels under any TLD, metadata.<cloud>
    # .<any-tail>, metadata-prefix registrable labels).
    # Legit: example.com, intel.com, hostinger.com,
    # x.vercel.app, siemens.example.com; SDK LAN/private
    # deliberate accepts untouched.
    def audit37_host_blocked?(host)
      labels = host.downcase.sub(/\.\z/, "").split(".")
      final = %w[
        switchbot meross tapo kasa wyze blink ring nest arlo eufy reolink
        dahua hikvision uniview axis hanwha bosch panasonic sony samsung
        lg sharp sanyo jvc kenwood clarion alpine gskill teamgroup pny
        lexar adata corsair kingston crucial wd seagate toshiba hitachi
        sandisk micron skhynix kioxia phison siliconmotion marvell
        broadcom qualcomm mediatek realtek atheros ralink intel amd nvidia
        arm riscv sifive ambarella novatek hisilicon rockchip allwinner
        amlogic unisoc spreadtrum exynos kirin tensor snapdragon dimensity
        helio
        # Audit38 L2 next fake-TLD final labels.
        dji autel skydio parrot ehang joby archer lilium volocopter
        eviation pipistrel diamond cirrus cessna piper beechcraft mooney
        robinson bell sikorsky leonardo airbus boeing lockheed northrop
        raytheon bae thales safran rollsroyce collins parker eaton legrand
        vertiv apc cyberpower tripplite belkin linksys netgear dlink asus
        acer biostar foxconn pegatron quanta compal wistron inventec flex
        jabil sanmina celestica benchmark plexus kimball scanfil kitron
        prevas semcon afry sweco wsp aecom jacobs fluor bechtel kbr wood
        worley technip saipem subsea7 bakerhughes halliburton schlumberger
        weatherford nov aker equinor shell exxon chevron total eni repsol
        conoco eog pioneer devon diamondback coterra ovintiv suncor cenovus
        imperial husky baytex whitecap vermilion tourmaline arc peyto
        birchcliff nuvista paramount advantage kelt spartan surge tamarack
        headwater gear yangarra inplay petrus pinecliff journey pieridae
        tidewater keyera pembina altagas gibson enbridge tcenergy
        kindermorgan williams oneok targa mplx energytransfer enterprise
        magellan plains buckeye nustar holly marathon valero pbf cvr delek
        ugi suburban amerigas ferrellgas spire atmos onegas southwestgas
        avista blackhills northwestern ottertail mdu allete alliant ameren
        cms dte duke edison eversource exelon firstenergy idacorp nextera
        nisource nrg oge pge pinnaclewest pnm portlandgeneral sempra
        southern unitil wect xcel aes algonquin atco brookfield
        capitalpower emera fortis hydroone innergex northland transalta
        boralex pattern clearway
        ]
      ddns = %w[
        no-ip ddns dyndns feste-ip spdns goip selfhost twodns myfritz
        duckdns localtunnel pagekite inlets frp nps devtunnels lhr
        netmaker nebula defined firezone wireguard openvpn pritunl outline
        shadowsocks v2ray ngrok trycloudflare cfargotunnel ts zerotier
        netbird twingate cloudflareaccess banyan perimeter81 catonetworks
        aryaka cradlepoint peplink teltonika digi lantronix moxa advantech
        siemens rockwell schneider abb noip dynu changeip pinggy zrok
        serveo telebit tunnelmole
        # Audit38 L2 next DDNS/tunnel labels.
        afraid freedns dynu changeip dnsdynamic entrydns sitelutions
        zoneedit easydns dnsexit pinggy zrok bore localhostrun serveo
        tunnelmole localxpose openziti ziti xray trojan hysteria tuic
        naiveproxy brook gost wireguard openvpn pritunl outline shadowsocks
        v2ray netmaker nebula defined firezone twingate perimeter81
        catonetworks aryaka cradlepoint peplink teltonika digi lantronix
        moxa advantech siemens rockwell schneider abb
        ]
      clouds = %w[
        hostinger bluehost godaddy namecheap dreamhost siteground
        a2hosting inmotion greengeeks hostgator liquidweb wpengine kinsta
        pantheon platformsh acquia heroku render railway flyio deno
        netlify vercel surge firebase supabase planetscale neon turso
        upstash cockroach yugabyte tidb singlestore snowflake databricks
        confluent aiven instaclustr atlas cosmos dynamodb firestore
        spanner bigtable aurora rds elasticache memorystore valkey
        dragonfly keydb garnet memcached hazelcast ignite gridgain
        coherence infinispan
        # Audit38 L2 metadata.<cloud> labels.
        google azure aws ec2 oci gcp openstack alibaba tencent baidu huawei
        digitalocean linode vultr hetzner ovh scaleway upcloud exoscale
        kamatera contabo netcup ionos cloudscale civo latitude cloudstack
        vsphere proxmox xen kvm hyperv vmware nutanix oracle ibm akamai
        ]
      prefixes = %w[
        metadata-server metadata-api instance-identity
        identity-credentials credentials token oauth-token access-token
        iam security-credentials meta-data userdata user-data cloud-init
        configdrive latest-metadata instance-token
        # Audit38 L2 metadata-prefix labels.
        imds ec2-metadata gce-metadata azure-metadata oci-metadata
        alibaba-metadata tencent-metadata baidu-metadata huawei-metadata
        openstack-metadata cloudstack-metadata vsphere-metadata
        proxmox-metadata xen-metadata kvm-metadata hyperv-metadata
        vmware-metadata nutanix-metadata digitalocean-metadata
        linode-metadata vultr-metadata hetzner-metadata ovh-metadata
        scaleway-metadata upcloud-metadata exoscale-metadata
        kamatera-metadata contabo-metadata netcup-metadata ionos-metadata
        cloudscale-metadata civo-metadata latitude-metadata metadata
        metadata-server instance-identity security-credentials meta-data
        userdata cloud-init configdrive instance-data compute-metadata
        instance-metadata cloud-metadata metadata-service
        ]
      return true if final.include?(labels[-1])
      # Audit38 L2: bare metadata names too.
      if labels.length == 1
        return ddns.include?(labels[0]) ||
               prefixes.include?(labels[0])
      end

      idx = labels.length - 2
      if labels.length >= 3 && labels[-1].length == 2 &&
         %w[co com org net ac gov edu].include?(labels[-2])
        idx = labels.length - 3
      end
      # Audit38 L2: <cloud>-metadata by shape.
      return true if ddns.include?(labels[idx]) ||
                     prefixes.include?(labels[idx]) ||
                     labels[idx].end_with?("-metadata")

      (0...(labels.length - 2)).any? do |i|
        labels[i] == "metadata" && clouds.include?(labels[i + 1])
      end
    end

    # Audit28 platform L2: wildcard-DNS names embedding
    # a private IP (127.0.0.1.sslip.io, 127-0-0-1.nip.io)
    # and loopback/router resolver hosts refuse at
    # config time, like webhooks; a public embedded IP
    # stays legal.
    def embedded_private_host?(host)
      dns = host.downcase.sub(/\.\z/, "")
      # Audit29 L2: DDNS/tunnel suffixes + metadata.goog.
      (%w[traefik.me local.gd routerlogin.net
         tplinkwifi.net metadata.goog duckdns.org no-ip.org no-ip.com no-ip.biz no-ip.info dynu.net afraid.org mooo.com chickenkiller.com strangled.net ignorelist.com ngrok-free.app ngrok.io ngrok.app trycloudflare.com loca.lt localtunnel.me serveo.net pagekite.me bore.pub localhost.run zrok.io fuf.me ddns.net dyndns.org changeip.com] +
         # Audit30 L2: next DDNS/tunnel + metadata.* hosts.
         %w[ddnsfree.com dynu.com dyn.com dyndns.com noip.com dnsdynamic.org zoneedit.com dnsmadeeasy.com cloudns.net he.net dynv6.net ipv64.net desec.io cfargotunnel.com tunnel.pyjam.as pyjam.as expose.dev sharedwithexpose.com instatunnel.my tunnelmole.net tunnelmole.com pinggy.link pinggy.io ssh-j.com localhost.direct localtest.me lvh.me vcap.me metadata.server metadata.host metadata.ad metadata.dc metadata.site metadata.google.com metadata.azure.internal metadata.local metadata.internal metadata.corp metadata.lan metadata.home metadata.private instance-data instance-data.ec2.internal compute-metadata computemetadata metadata.google.internal metadata.exchange] +
         # Audit31 L2: next service suffixes, legacy DynDNS/DDNS/tunnel suffixes and metadata hostnames (gaming/brand final labels zoom/teams/webex/whereby/gather/spatial/vrchat/roblox/minecraft/steam/battle/blizzard/riot/valorant and SDK LAN .localdomain/home.arpa stay deliberate legal).
         %w[
         cloudflareaccess.com ngrok-free.dev telebit.io telebit.cloud ts.net netbird.io zerotier.com husarnet.com
         outray.dev no-ip.net dyndns-home.com dyndns-office.com dyndns-remote.com dyndns-server.com dyndns-web.com
         dyndns-wiki.com dyndns-blog.com dyndns-at-home.com dyndns-at-work.com dyndns-pics.com dyndns-ip.com
         dyndns.info dyndns.tv dyndns.ws dyndns.name dyndns.mobi dyndns.cc dyndns.pro dyndns.biz dyndns.us
         homeip.net homelinux.com homelinux.net homelinux.org dnsalias.com dnsalias.net dnsalias.org dnsdojo.com
         dontexist.com dontexist.net doomdns.com getmyip.com gotdns.com hobby-site.com homeftp.net homeunix.com
         is-a-geek.com is-a-chef.com is-an-engineer.com is-a-linux-user.org kicks-ass.net mine.nu selfip.com
         selfip.net servebbs.com serveftp.net servegame.org servehttp.com serveirc.com servemp3.com servep2p.com
         servepics.com servequake.com serveusers.com simple-url.com thruhere.net freeddns.org ddns.me dynu.org
         changeip.net changeip.org dnsdynamic.net zoneedit.net cloudns.org metadata.azure.com imds.azure.com
         instance-metadata instance-metadata.internal cloud-metadata cloud-metadata.internal openstack-metadata
         metadata-service metadata-service.internal instance-data-compute metadata-compute
         compute-metadata.internal metadata.ec2.internal metadata.aws.internal metadata.gcp.internal
         metadata.openstack.internal metadata.alibaba.internal metadata.oracle.internal metadata.oci.internal
         metadata.compute.internal imds.local imds.internal imds.corp imds.lan metadata2.google.internal] +
         # Audit32 L2: next service/device suffixes, router/NAS/No-IP-legacy DDNS + tunnel suffixes, metadata.google/metadata.<cloud>.com + metadata.openstack.org (CMS/brand final labels appwrite/pocketbase/directus/strapi/keystone/sanity/contentful/wordpress/drupal/joomla/magento/shopify/woocommerce/prestashop/opencart and SDK LAN .localdomain/home.arpa/.example/private IPs stay deliberate legal).
         %w[
         ddnss.de hopto.org zapto.org sytes.net myftp.org myvnc.com dlinkddns.com tplinkdns.com
         asuscomm.com mynetgear.com synology.me quickconnect.to myqnapcloud.com qnapcloud.com
         wd2go.com mycloud.com ngrok.dev netbird.cloud zerotier.one twingate.com tailscale.com
         tailscale.net headscale.net metadata.google metadata.aliyun.com metadata.alibabacloud.com
         metadata.tencent.com metadata.baidu.com metadata.huawei.com metadata.digitalocean.com
         metadata.linode.com metadata.vultr.com metadata.hetzner.com metadata.ovh.com
         metadata.scaleway.com metadata.upcloud.com metadata.oraclecloud.com metadata.ibm.com
         metadata.sap.com metadata.vmware.com metadata.nutanix.com metadata.openstack.org
         ec2-metadata ecs-metadata task-metadata container-metadata metadata.ecs.internal
         metadata.aks.internal metadata.gke.internal metadata.eks.internal imds.azure.internal] +
         # Audit33 L2: next service/device suffixes, FreeDNS/No-IP-legacy/Dynu DDNS + tunnel suffixes (plex.direct incl. embedded-IP forms), metadata.<cloud>.com + metadata.aws/ec2/oci (CMS/brand final labels ghost/hugo/jekyll/gatsby/nextjs/nuxt/svelte/astro/eleventy/hexo/pelican/mkdocs/docusaurus/gitbook/mediawiki/dokuwiki/bookstack/outline/wikijs/xwiki/redmine/mantis/bugzilla/xiaomi/daikin/mitsubishi/panasonic/toshiba/sharp/hitachi/fujitsu/gree/midea/bosch/siemens/miele/electrolux/frigidaire/kenmore/haier/hisense, zoom/webex/whereby and SDK LAN .example lookalikes/private metadata IPs stay deliberate legal; example.com stays legal).
         %w[
         crabdance.com twilightparadox.com theworkpc.com serveftp.com servegame.com
         serveminecraft.net serveblog.net servecool.com servebeer.com dynns.com dynns.org dynns.net
         tunnelto.dev dataplicity.com remote.it balena-cloud.com openziti.io netfoundry.io
         plex.direct ddns.org ddns.info ddns.biz ddns.us ddns.eu ddns.de
         metadata.oci.oraclecloud.com metadata.oracle.com metadata.ibmcloud.com
         metadata.bluemix.net metadata.softlayer.com metadata.rackspace.com
         metadata.rackspacecloud.com metadata.akamai.com metadata.ovhcloud.com
         metadata.exoscale.com metadata.exoscale.ch metadata.cloudscale.ch metadata.infomaniak.com
         metadata.hostinger.com metadata.namecheap.com metadata.godaddy.com metadata.aws
         metadata.ec2 metadata.oci
         # Audit34 L2: next service/device suffixes, DDNS/tunnel names, metadata.<cloud>.com + metadata.<svc>.{cloud,server,host,ad,dc,site}, localho.st embedded-IP (CMS/productivity + appliance final labels wordpress..smartsheet/whirlpool..youview, deliberate-legal public hosting run.app/vercel.app-class and SDK LAN names stay legal; example.com stays legal).
         instance-data.cloud instance-data.server instance-data.host instance-data.ad
         instance-data.dc instance-data.site imds.cloud imds.server imds.host imds.ad imds.dc
         imds.site compute-metadata.cloud compute-metadata.server compute-metadata.host
         compute-metadata.ad compute-metadata.dc compute-metadata.site instance-metadata.cloud
         instance-metadata.server instance-metadata.host instance-metadata.ad instance-metadata.dc
         instance-metadata.site cloud-metadata.cloud cloud-metadata.server cloud-metadata.host
         cloud-metadata.ad cloud-metadata.dc cloud-metadata.site metadata-service.cloud
         metadata-service.server metadata-service.host metadata-service.ad metadata-service.dc
         metadata-service.site
         dyndns-free.com dyndns-mail.com noip.me dedyn.io dynamic-dns.net ddns.mobi ddns.name
         ddns.cc ddns.tv ddns.ws dynu.biz dynu.info dynu.us dynu.eu dynu.de dynu.ca dynu.me dynu.tv
         dynu.ws dynu.mobi dynu.name dynu.cc devtunnels.ms tunnels.dev openvpn.net openvpn.cloud
         twingate.io zscaler.net zscaler.com netskope.com cloudflare-gateway.com warp.plus
         lndo.site ddev.site localho.st metadata.contabo.com metadata.ionos.com metadata.civo.com
         metadata.kamatera.com metadata.hostwinds.com metadata.greencloud.com metadata.racknerd.com
         metadata.buyvm.com metadata.virmach.com metadata.netcup.com metadata.hosthatch.com
         metadata.servarica.com metadata.crunchbits.com metadata.terrahost.com
         metadata.clouvider.com metadata.alexhost.com metadata.flokinet.com
         metadata.orangewebsite.com metadata.gcp.cloud metadata.gcp.server metadata.gcp.host
         metadata.gcp.ad metadata.gcp.dc metadata.gcp.site metadata.google.cloud
         metadata.google.server metadata.google.host metadata.google.ad metadata.google.dc
         metadata.google.site metadata.aws.cloud metadata.aws.server metadata.aws.host
         metadata.aws.ad metadata.aws.dc metadata.aws.site metadata.ec2.cloud metadata.ec2.server
         metadata.ec2.host metadata.ec2.ad metadata.ec2.dc metadata.ec2.site metadata.azure.cloud
         metadata.azure.server metadata.azure.host metadata.azure.ad metadata.azure.dc
         metadata.azure.site metadata.oci.cloud metadata.oci.server metadata.oci.host
         metadata.oci.ad metadata.oci.dc metadata.oci.site metadata.oracle.cloud
         metadata.oracle.server metadata.oracle.host metadata.oracle.ad metadata.oracle.dc
         metadata.oracle.site metadata.ibm.cloud metadata.ibm.server metadata.ibm.host
         metadata.ibm.ad metadata.ibm.dc metadata.ibm.site metadata.alibaba.cloud
         metadata.alibaba.server metadata.alibaba.host metadata.alibaba.ad metadata.alibaba.dc
         metadata.alibaba.site metadata.aliyun.cloud metadata.aliyun.server metadata.aliyun.host
         metadata.aliyun.ad metadata.aliyun.dc metadata.aliyun.site metadata.tencent.cloud
         metadata.tencent.server metadata.tencent.host metadata.tencent.ad metadata.tencent.dc
         metadata.tencent.site metadata.baidu.cloud metadata.baidu.server metadata.baidu.host
         metadata.baidu.ad metadata.baidu.dc metadata.baidu.site metadata.volcengine.cloud
         metadata.volcengine.server metadata.volcengine.host metadata.volcengine.ad
         metadata.volcengine.dc metadata.volcengine.site metadata.huawei.cloud
         metadata.huawei.server metadata.huawei.host metadata.huawei.ad metadata.huawei.dc
         metadata.huawei.site metadata.openstack.cloud metadata.openstack.server
         metadata.openstack.host metadata.openstack.ad metadata.openstack.dc
         metadata.openstack.site metadata.kubernetes.cloud metadata.kubernetes.server
         metadata.kubernetes.host metadata.kubernetes.ad metadata.kubernetes.dc
         metadata.kubernetes.site metadata.k8s.cloud metadata.k8s.server metadata.k8s.host
         metadata.k8s.ad metadata.k8s.dc metadata.k8s.site metadata.docker.cloud
         metadata.docker.server metadata.docker.host metadata.docker.ad metadata.docker.dc
         metadata.docker.site metadata.consul.cloud metadata.consul.server metadata.consul.host
         metadata.consul.ad metadata.consul.dc metadata.consul.site metadata.vault.cloud
         metadata.vault.server metadata.vault.host metadata.vault.ad metadata.vault.dc
         metadata.vault.site metadata.nomad.cloud metadata.nomad.server metadata.nomad.host
         metadata.nomad.ad metadata.nomad.dc metadata.nomad.site metadata.etcd.cloud
         metadata.etcd.server metadata.etcd.host metadata.etcd.ad metadata.etcd.dc
         metadata.etcd.site metadata.zookeeper.cloud metadata.zookeeper.server
         metadata.zookeeper.host metadata.zookeeper.ad metadata.zookeeper.dc
         metadata.zookeeper.site metadata.kafka.cloud metadata.kafka.server metadata.kafka.host
         metadata.kafka.ad metadata.kafka.dc metadata.kafka.site metadata.redis.cloud
         metadata.redis.server metadata.redis.host metadata.redis.ad metadata.redis.dc
         metadata.redis.site metadata.mysql.cloud metadata.mysql.server metadata.mysql.host
         metadata.mysql.ad metadata.mysql.dc metadata.mysql.site metadata.postgres.cloud
         metadata.postgres.server metadata.postgres.host metadata.postgres.ad metadata.postgres.dc
         metadata.postgres.site metadata.mongodb.cloud metadata.mongodb.server
         metadata.mongodb.host metadata.mongodb.ad metadata.mongodb.dc metadata.mongodb.site
         metadata.elasticsearch.cloud metadata.elasticsearch.server metadata.elasticsearch.host
         # Audit35 L2 resolver/DDNS/metadata.
         metadata.alibaba.com metadata.volcengine.com metadata.openstack.com metadata.kubernetes.com
         metadata.docker.com metadata.consul.com metadata.vault.com metadata.nomad.com
         metadata.etcd.com metadata.zookeeper.com metadata.kafka.com metadata.redis.com
         metadata.mysql.com metadata.postgres.com metadata.mongodb.com metadata.elasticsearch.com
         metadata.gcp.com metadata.aws.com metadata.ec2.com metadata.oci.com
         metadata.k8s.com
         freemyip.com dynv6.com ipv64.de tunnelbroker.net
         sixxs.net gogo6.com freenet6.net teredo.net
         miredo.net isatap.net inlets.dev tailscale.io
         netbird.com headscale.io wireguard.com openvpn.com
         pritunl.com outline.com shadowsocks.com v2ray.com
         xray.com trojan.com hysteria.com tuic.com
         clash.com zerotier-one.com duckdns.com noip.org
         noip.net noip.biz noip.info noip.us
         noip.eu noip.de noip.ca dyndns.net
         dyndns.eu dyndns.de dyndns.ca dyndns.me
         ddns.ca dynu.io changeip.info changeip.biz
         freeddns.com freeddns.net freeddns.info dedyn.com
         dedyn.net dedyn.org dynamic-dns.com dynamic-dns.org
         dynamic-dns.info ngrok.com ngrok.net devtunnels.com
         devtunnels.io devtunnels.net tunnels.com tunnels.io
         tunnels.net localtunnel.com localtunnel.io serveo.com
         serveo.io pagekite.com pagekite.io expose.io
         bore.com bore.io inlets.com inlets.io
         frp.com nps.com metadata.digitalocean.cloud metadata.digitalocean.server
         metadata.linode.cloud metadata.linode.server metadata.akamai.cloud metadata.akamai.server
         metadata.vultr.cloud metadata.vultr.server metadata.hetzner.cloud metadata.hetzner.server
         metadata.ovh.cloud metadata.ovh.server metadata.scaleway.cloud metadata.scaleway.server
         metadata.upcloud.cloud metadata.upcloud.server metadata.contabo.cloud metadata.contabo.server
         metadata.ionos.cloud metadata.ionos.server metadata.civo.cloud metadata.civo.server
         metadata.kamatera.cloud metadata.kamatera.server metadata.hostwinds.cloud metadata.hostwinds.server
         metadata.greencloud.cloud metadata.greencloud.server metadata.racknerd.cloud metadata.racknerd.server
         metadata.buyvm.cloud metadata.buyvm.server metadata.virmach.cloud metadata.virmach.server
         metadata.netcup.cloud metadata.netcup.server metadata.hosthatch.cloud metadata.hosthatch.server
         metadata.servarica.cloud metadata.servarica.server metadata.crunchbits.cloud metadata.crunchbits.server
         metadata.terrahost.cloud metadata.terrahost.server metadata.clouvider.cloud metadata.clouvider.server
         metadata.alexhost.cloud metadata.alexhost.server metadata.flokinet.cloud metadata.flokinet.server
         metadata.orangewebsite.cloud metadata.orangewebsite.server metadata.gcp.intranet metadata.gcp.network
         metadata.gcp.domain metadata.gcp.zone metadata.gcp.region metadata.gcp.az
         metadata.gcp.vpc metadata.gcp.vnet metadata.gcp.subnet metadata.gcp.cluster
         metadata.gcp.node metadata.gcp.instance metadata.gcp.vm metadata.gcp.hypervisor
         metadata.google.intranet metadata.google.network metadata.google.domain metadata.google.zone
         metadata.google.region metadata.google.az metadata.google.vpc metadata.google.vnet
         metadata.google.subnet metadata.google.cluster metadata.google.node metadata.google.instance
         metadata.google.vm metadata.google.hypervisor metadata.aws.intranet metadata.aws.network
         metadata.aws.domain metadata.aws.zone metadata.aws.region metadata.aws.az
         metadata.aws.vpc metadata.aws.vnet metadata.aws.subnet metadata.aws.cluster
         metadata.aws.node metadata.aws.instance metadata.aws.vm metadata.aws.hypervisor
         metadata.ec2.intranet metadata.ec2.network metadata.ec2.domain metadata.ec2.zone
         metadata.ec2.region metadata.ec2.az metadata.ec2.vpc metadata.ec2.vnet
         metadata.ec2.subnet metadata.ec2.cluster metadata.ec2.node metadata.ec2.instance
         metadata.ec2.vm metadata.ec2.hypervisor metadata.azure.intranet metadata.azure.network
         metadata.azure.domain metadata.azure.zone metadata.azure.region metadata.azure.az
         metadata.azure.vpc metadata.azure.vnet metadata.azure.subnet metadata.azure.cluster
         metadata.azure.node metadata.azure.instance metadata.azure.vm metadata.azure.hypervisor
         metadata.oci.intranet metadata.oci.network metadata.oci.domain metadata.oci.zone
         metadata.oci.region metadata.oci.az metadata.oci.vpc metadata.oci.vnet
         metadata.oci.subnet metadata.oci.cluster metadata.oci.node metadata.oci.instance
         metadata.oci.vm metadata.oci.hypervisor metadata.oracle.intranet metadata.oracle.network
         metadata.oracle.domain metadata.oracle.zone metadata.oracle.region metadata.oracle.az
         metadata.oracle.vpc metadata.oracle.vnet metadata.oracle.subnet metadata.oracle.cluster
         metadata.oracle.node metadata.oracle.instance metadata.oracle.vm metadata.oracle.hypervisor
         metadata.ibm.intranet metadata.ibm.network metadata.ibm.domain metadata.ibm.zone
         metadata.ibm.region metadata.ibm.az metadata.ibm.vpc metadata.ibm.vnet
         metadata.ibm.subnet metadata.ibm.cluster metadata.ibm.node metadata.ibm.instance
         metadata.ibm.vm metadata.ibm.hypervisor metadata.alibaba.intranet metadata.alibaba.network
         metadata.alibaba.domain metadata.alibaba.zone metadata.alibaba.region metadata.alibaba.az
         metadata.alibaba.vpc metadata.alibaba.vnet metadata.alibaba.subnet metadata.alibaba.cluster
         metadata.alibaba.node metadata.alibaba.instance metadata.alibaba.vm metadata.alibaba.hypervisor
         metadata.aliyun.intranet metadata.aliyun.network metadata.aliyun.domain metadata.aliyun.zone
         metadata.aliyun.region metadata.aliyun.az metadata.aliyun.vpc metadata.aliyun.vnet
         metadata.aliyun.subnet metadata.aliyun.cluster metadata.aliyun.node metadata.aliyun.instance
         metadata.aliyun.vm metadata.aliyun.hypervisor metadata.tencent.intranet metadata.tencent.network
         metadata.tencent.domain metadata.tencent.zone metadata.tencent.region metadata.tencent.az
         metadata.tencent.vpc metadata.tencent.vnet metadata.tencent.subnet metadata.tencent.cluster
         metadata.tencent.node metadata.tencent.instance metadata.tencent.vm metadata.tencent.hypervisor
         metadata.baidu.intranet metadata.baidu.network metadata.baidu.domain metadata.baidu.zone
         metadata.baidu.region metadata.baidu.az metadata.baidu.vpc metadata.baidu.vnet
         metadata.baidu.subnet metadata.baidu.cluster metadata.baidu.node metadata.baidu.instance
         metadata.baidu.vm metadata.baidu.hypervisor metadata.volcengine.intranet metadata.volcengine.network
         metadata.volcengine.domain metadata.volcengine.zone metadata.volcengine.region metadata.volcengine.az
         metadata.volcengine.vpc metadata.volcengine.vnet metadata.volcengine.subnet metadata.volcengine.cluster
         metadata.volcengine.node metadata.volcengine.instance metadata.volcengine.vm metadata.volcengine.hypervisor
         metadata.huawei.intranet metadata.huawei.network metadata.huawei.domain metadata.huawei.zone
         metadata.huawei.region metadata.huawei.az metadata.huawei.vpc metadata.huawei.vnet
         metadata.huawei.subnet metadata.huawei.cluster metadata.huawei.node metadata.huawei.instance
         metadata.huawei.vm metadata.huawei.hypervisor metadata.openstack.intranet metadata.openstack.network
         metadata.openstack.domain metadata.openstack.zone metadata.openstack.region metadata.openstack.az
         metadata.openstack.vpc metadata.openstack.vnet metadata.openstack.subnet metadata.openstack.cluster
         metadata.openstack.node metadata.openstack.instance metadata.openstack.vm metadata.openstack.hypervisor
         metadata.kubernetes.intranet metadata.kubernetes.network metadata.kubernetes.domain metadata.kubernetes.zone
         metadata.kubernetes.region metadata.kubernetes.az metadata.kubernetes.vpc metadata.kubernetes.vnet
         metadata.kubernetes.subnet metadata.kubernetes.cluster metadata.kubernetes.node metadata.kubernetes.instance
         metadata.kubernetes.vm metadata.kubernetes.hypervisor metadata.k8s.intranet metadata.k8s.network
         metadata.k8s.domain metadata.k8s.zone metadata.k8s.region metadata.k8s.az
         metadata.k8s.vpc metadata.k8s.vnet metadata.k8s.subnet metadata.k8s.cluster
         metadata.k8s.node metadata.k8s.instance metadata.k8s.vm metadata.k8s.hypervisor
         metadata.docker.intranet metadata.docker.network metadata.docker.domain metadata.docker.zone
         metadata.docker.region metadata.docker.az metadata.docker.vpc metadata.docker.vnet
         metadata.docker.subnet metadata.docker.cluster metadata.docker.node metadata.docker.instance
         metadata.docker.vm metadata.docker.hypervisor metadata.consul.intranet metadata.consul.network
         metadata.consul.domain metadata.consul.zone metadata.consul.region metadata.consul.az
         metadata.consul.vpc metadata.consul.vnet metadata.consul.subnet metadata.consul.cluster
         metadata.consul.node metadata.consul.instance metadata.consul.vm metadata.consul.hypervisor
         metadata.vault.intranet metadata.vault.network metadata.vault.domain metadata.vault.zone
         metadata.vault.region metadata.vault.az metadata.vault.vpc metadata.vault.vnet
         metadata.vault.subnet metadata.vault.cluster metadata.vault.node metadata.vault.instance
         metadata.vault.vm metadata.vault.hypervisor metadata.nomad.intranet metadata.nomad.network
         metadata.nomad.domain metadata.nomad.zone metadata.nomad.region metadata.nomad.az
         metadata.nomad.vpc metadata.nomad.vnet metadata.nomad.subnet metadata.nomad.cluster
         metadata.nomad.node metadata.nomad.instance metadata.nomad.vm metadata.nomad.hypervisor
         metadata.etcd.intranet metadata.etcd.network metadata.etcd.domain metadata.etcd.zone
         metadata.etcd.region metadata.etcd.az metadata.etcd.vpc metadata.etcd.vnet
         metadata.etcd.subnet metadata.etcd.cluster metadata.etcd.node metadata.etcd.instance
         metadata.etcd.vm metadata.etcd.hypervisor metadata.zookeeper.intranet metadata.zookeeper.network
         metadata.zookeeper.domain metadata.zookeeper.zone metadata.zookeeper.region metadata.zookeeper.az
         metadata.zookeeper.vpc metadata.zookeeper.vnet metadata.zookeeper.subnet metadata.zookeeper.cluster
         metadata.zookeeper.node metadata.zookeeper.instance metadata.zookeeper.vm metadata.zookeeper.hypervisor
         metadata.kafka.intranet metadata.kafka.network metadata.kafka.domain metadata.kafka.zone
         metadata.kafka.region metadata.kafka.az metadata.kafka.vpc metadata.kafka.vnet
         metadata.kafka.subnet metadata.kafka.cluster metadata.kafka.node metadata.kafka.instance
         metadata.kafka.vm metadata.kafka.hypervisor metadata.redis.intranet metadata.redis.network
         metadata.redis.domain metadata.redis.zone metadata.redis.region metadata.redis.az
         metadata.redis.vpc metadata.redis.vnet metadata.redis.subnet metadata.redis.cluster
         metadata.redis.node metadata.redis.instance metadata.redis.vm metadata.redis.hypervisor
         metadata.mysql.intranet metadata.mysql.network metadata.mysql.domain metadata.mysql.zone
         metadata.mysql.region metadata.mysql.az metadata.mysql.vpc metadata.mysql.vnet
         metadata.mysql.subnet metadata.mysql.cluster metadata.mysql.node metadata.mysql.instance
         metadata.mysql.vm metadata.mysql.hypervisor metadata.postgres.intranet metadata.postgres.network
         metadata.postgres.domain metadata.postgres.zone metadata.postgres.region metadata.postgres.az
         metadata.postgres.vpc metadata.postgres.vnet metadata.postgres.subnet metadata.postgres.cluster
         metadata.postgres.node metadata.postgres.instance metadata.postgres.vm metadata.postgres.hypervisor
         metadata.mongodb.intranet metadata.mongodb.network metadata.mongodb.domain metadata.mongodb.zone
         metadata.mongodb.region metadata.mongodb.az metadata.mongodb.vpc metadata.mongodb.vnet
         metadata.mongodb.subnet metadata.mongodb.cluster metadata.mongodb.node metadata.mongodb.instance
         metadata.mongodb.vm metadata.mongodb.hypervisor metadata.elasticsearch.intranet metadata.elasticsearch.network
         metadata.elasticsearch.domain metadata.elasticsearch.zone metadata.elasticsearch.region metadata.elasticsearch.az
         metadata.elasticsearch.vpc metadata.elasticsearch.vnet metadata.elasticsearch.subnet metadata.elasticsearch.cluster
         metadata.elasticsearch.node metadata.elasticsearch.instance metadata.elasticsearch.vm metadata.elasticsearch.hypervisor
         instance-data.intranet instance-data.network instance-data.domain instance-data.zone
         instance-data.region instance-data.az instance-data.vpc instance-data.vnet
         instance-data.subnet instance-data.cluster instance-data.node instance-data.instance
         instance-data.vm instance-data.hypervisor imds.intranet imds.network
         imds.domain imds.zone imds.region imds.vpc
         imds.vnet imds.subnet imds.cluster imds.node
         imds.instance imds.vm imds.hypervisor compute-metadata.intranet
         compute-metadata.network compute-metadata.domain compute-metadata.zone compute-metadata.region
         compute-metadata.az compute-metadata.vpc compute-metadata.vnet compute-metadata.subnet
         compute-metadata.cluster compute-metadata.node compute-metadata.instance compute-metadata.vm
         compute-metadata.hypervisor instance-metadata.intranet instance-metadata.network instance-metadata.domain
         instance-metadata.zone instance-metadata.region instance-metadata.az instance-metadata.vpc
         instance-metadata.vnet instance-metadata.subnet instance-metadata.cluster instance-metadata.node
         instance-metadata.instance instance-metadata.vm instance-metadata.hypervisor cloud-metadata.intranet
         cloud-metadata.network cloud-metadata.domain cloud-metadata.zone cloud-metadata.region
         cloud-metadata.az cloud-metadata.vpc cloud-metadata.vnet cloud-metadata.subnet
         cloud-metadata.cluster cloud-metadata.node cloud-metadata.instance cloud-metadata.vm
         cloud-metadata.hypervisor metadata-service.intranet metadata-service.network metadata-service.domain
         metadata-service.zone metadata-service.region metadata-service.az metadata-service.vpc
         metadata-service.vnet metadata-service.subnet metadata-service.cluster metadata-service.node
         metadata-service.instance metadata-service.vm metadata-service.hypervisor
         metadata.elasticsearch.ad metadata.elasticsearch.dc metadata.elasticsearch.site
         # Audit36 L2 resolver/DDNS/metadata + fritz.box.
         no-ip.us no-ip.eu no-ip.de no-ip.ca no-ip.me no-ip.tv feste-ip.net spdns.de goip.de
         selfhost.de twodns.de ddns-home.de myfritz.net banyan.com perimeter81.com
         catonetworks.com aryaka.com cradlepoint.com peplink.com teltonika.com digi.com
         lantronix.com moxa.com advantech.com siemens.com rockwell.com schneider.com abb.com
         duckdns.net localtunnel.net pagekite.net inlets.net frp.io nps.io devtunnels.dev
         lhr.life netmaker.io nebula.io defined.net firezone.dev wireguard.io openvpn.io
         pritunl.io outline.io shadowsocks.io v2ray.io fritz.box metadata.hostinger.com
         metadata.hostinger.cloud metadata.hostinger.server metadata.bluehost.com
         metadata.bluehost.cloud metadata.bluehost.server metadata.godaddy.com
         metadata.godaddy.cloud metadata.godaddy.server metadata.namecheap.com
         metadata.namecheap.cloud metadata.namecheap.server metadata.dreamhost.com
         metadata.dreamhost.cloud metadata.dreamhost.server metadata.siteground.com
         metadata.siteground.cloud metadata.siteground.server metadata.a2hosting.com
         metadata.a2hosting.cloud metadata.a2hosting.server metadata.inmotion.com
         metadata.inmotion.cloud metadata.inmotion.server metadata.greengeeks.com
         metadata.greengeeks.cloud metadata.greengeeks.server metadata.hostgator.com
         metadata.hostgator.cloud metadata.hostgator.server metadata.liquidweb.com
         metadata.liquidweb.cloud metadata.liquidweb.server metadata.wpengine.com
         metadata.wpengine.cloud metadata.wpengine.server metadata.kinsta.com
         metadata.kinsta.cloud metadata.kinsta.server metadata.pantheon.com
         metadata.pantheon.cloud metadata.pantheon.server metadata.platformsh.com
         metadata.platformsh.cloud metadata.platformsh.server metadata.acquia.com
         metadata.acquia.cloud metadata.acquia.server metadata.heroku.com metadata.heroku.cloud
         metadata.heroku.server metadata.render.com metadata.render.cloud
         metadata.render.server metadata.railway.com metadata.railway.cloud
         metadata.railway.server metadata.flyio.com metadata.flyio.cloud metadata.flyio.server
         metadata.deno.com metadata.deno.cloud metadata.deno.server metadata.netlify.com
         metadata.netlify.cloud metadata.netlify.server metadata.vercel.com
         metadata.vercel.cloud metadata.vercel.server metadata.surge.com metadata.surge.cloud
         metadata.surge.server metadata.firebase.com metadata.firebase.cloud
         metadata.firebase.server metadata.supabase.com metadata.supabase.cloud
         metadata.supabase.server metadata.planetscale.com metadata.planetscale.cloud
         metadata.planetscale.server metadata.neon.com metadata.neon.cloud metadata.neon.server
         metadata.turso.com metadata.turso.cloud metadata.turso.server metadata.upstash.com
         metadata.upstash.cloud metadata.upstash.server metadata.cockroach.com
         metadata.cockroach.cloud metadata.cockroach.server metadata.yugabyte.com
         metadata.yugabyte.cloud metadata.yugabyte.server metadata.tidb.com metadata.tidb.cloud
         metadata.tidb.server metadata.singlestore.com metadata.singlestore.cloud
         metadata.singlestore.server metadata.snowflake.com metadata.snowflake.cloud
         metadata.snowflake.server metadata.databricks.com metadata.databricks.cloud
         metadata.databricks.server metadata.confluent.com metadata.confluent.cloud
         metadata.confluent.server metadata.aiven.com metadata.aiven.cloud
         metadata.aiven.server metadata.instaclustr.com metadata.instaclustr.cloud
         metadata.instaclustr.server metadata.atlas.com metadata.atlas.cloud
         metadata.atlas.server metadata.cosmos.com metadata.cosmos.cloud metadata.cosmos.server
         metadata.dynamodb.com metadata.dynamodb.cloud metadata.dynamodb.server
         metadata.firestore.com metadata.firestore.cloud metadata.firestore.server
         metadata.spanner.com metadata.spanner.cloud metadata.spanner.server
         metadata.bigtable.com metadata.bigtable.cloud metadata.bigtable.server
         metadata.aurora.com metadata.aurora.cloud metadata.aurora.server metadata.rds.com
         metadata.rds.cloud metadata.rds.server metadata.elasticache.com
         metadata.elasticache.cloud metadata.elasticache.server metadata.memorystore.com
         metadata.memorystore.cloud metadata.memorystore.server metadata.valkey.com
         metadata.valkey.cloud metadata.valkey.server metadata.dragonfly.com
         metadata.dragonfly.cloud metadata.dragonfly.server metadata.keydb.com
         metadata.keydb.cloud metadata.keydb.server metadata.garnet.com metadata.garnet.cloud
         metadata.garnet.server metadata.memcached.com metadata.memcached.cloud
         metadata.memcached.server metadata.hazelcast.com metadata.hazelcast.cloud
         metadata.hazelcast.server metadata.ignite.com metadata.ignite.cloud
         metadata.ignite.server metadata.gridgain.com metadata.gridgain.cloud
         metadata.gridgain.server metadata.coherence.com metadata.coherence.cloud
         metadata.coherence.server metadata.infinispan.com metadata.infinispan.cloud
         metadata.infinispan.server
         ]).each do |name|
        return true if dns == name || dns.end_with?(".#{name}")
      end
      %w[.sslip.io .nip.io .xip.io].each do |suffix|
        next unless dns.end_with?(suffix)

        # Audit30 L2: suffix-label spellings
        # (127.0.0.1.app.sslip.io, 127-0-0-1-app.sslip.io).
        tokens = dns[0...-suffix.length].split(/[.-]/)
        return false if tokens.empty?

        numeric = ->(part) { part.match?(/\A(?:0x[0-9a-f]+|[0-9]+)\z/) }
        runs = []
        current = []
        tokens.each do |token|
          if numeric.call(token)
            current << token
          elsif !current.empty?
            runs << current
            current = []
          end
        end
        runs << current unless current.empty?
        run = []
        runs.reverse_each.with_index do |candidate, idx|
          if (idx.zero? && numeric.call(tokens.last)) ||
             candidate.length >= 2 ||
             candidate.first.start_with?("0x") ||
             candidate.first.length >= 7
            run = candidate
            break
          end
        end
        # Audit32 L2: bare wildcard-DNS, no numeric token.
        return runs.empty? if run.empty?

        values = run.last(4).map do |part|
          if part.start_with?("0x")
            part[2..].to_i(16)
          elsif part.length > 1 && part.start_with?("0") &&
                !part.include?("8") && !part.include?("9")
            part.to_i(8)
          else
            part.to_i(10)
          end
        end
        limits = [[4_294_967_295], [255, 16_777_215],
                  [255, 255, 65_535],
                  [255, 255, 255, 255]][values.length - 1]
        return true if values.each_index.any? { |i| values[i] > limits[i] }

        packed = case values.length
                 when 1 then values[0]
                 when 2 then (values[0] << 24) | values[1]
                 when 3 then (values[0] << 24) | (values[1] << 16) | values[2]
                 else (values[0] << 24) | (values[1] << 16) |
                      (values[2] << 8) | values[3]
                 end
        a = packed >> 24
        b = (packed >> 16) & 255
        c = (packed >> 8) & 255
        return a.zero? || a == 10 || a == 127 || a >= 240 ||
               (a == 100 && (64..127).cover?(b)) ||
               (a == 169 && b == 254) ||
               (a == 172 && (16..31).cover?(b)) ||
               (a == 192 && (b == 168 ||
                 (b.zero? && [0, 2].include?(c)) ||
                 (b == 88 && c == 99))) ||
               (a == 198 && ([18, 19].include?(b) ||
                 (b == 51 && c == 100))) ||
               (a == 203 && b.zero? && c == 113)
      end
      false
    end

    def parse_base_url(base_url)
      bad = lambda do |why|
        GharBase.validation_error(
          "base_url sahi nahi hai (#{why}) / base_url must be an " \
          "http(s) origin like 'https://example.com' or " \
          "'http://127.0.0.1:8765' -- no userinfo, query, " \
          "fragment or path")
      end
      raise bad.call("string chahiye") unless base_url.is_a?(String) &&
                                              !base_url.empty?
      if base_url.match?(/[\s\x00-\x1f\x7f\\]/)
        raise bad.call("whitespace/control/backslash")
      end
      if base_url.include?("?") || base_url.include?("#")
        raise bad.call("query/fragment nahi chalega")
      end
      # Audit22 platform M3: refuse a typed IDN/deviation host.
      # This SDK has no vetted IDNA2008 in its dependency-free
      # contract, and downcase folds e.g. the Kelvin sign to
      # plain "k" -- a different domain than configured, so
      # credentials/API key would go to its owner. Judge the
      # raw authority (parsers may normalise first); legit
      # ASCII and xn-- punycode hosts work, write the xn--
      # form for IDN.
      authority = base_url.split("://", 2)[1].to_s
                          .split("/", 2)[0].to_s
                          .split("@").last.to_s
      raw_host = if authority.start_with?("[")
                   authority[1...authority.index("]")].to_s
                 else
                   authority.split(":", 2)[0].to_s
                 end
      if raw_host.match?(/[^\u0000-\u007f%]/)
        raise bad.call("host ke is akshar ka punycode (xn--) " \
                       "roop likho; ye spelling dusre domain " \
                       "par ja sakti hai")
      end

      uri = begin
        URI.parse(base_url)
      rescue URI::InvalidURIError, URI::InvalidComponentError
        nil
      end
      raise bad.call("host/port sahi nahi hai") if uri.nil?

      scheme = uri.scheme.to_s.downcase
      unless %w[http https].include?(scheme)
        raise bad.call("sirf http/https chalega")
      end
      # Audit24 platform L6: empty userinfo (https://@host)
      # refuses too -- userinfo is "" there, not nil.
      unless uri.userinfo.nil?
        raise bad.call("userinfo nahi chalega")
      end

      # URI#hostname strips IPv6 brackets; URI#host keeps them,
      # which broke the loopback check for http://[::1] (CI).
      host = (uri.respond_to?(:hostname) ? uri.hostname : uri.host)
             .to_s.downcase.sub(/\A\[(.*)\]\z/, '\1')
      raise bad.call("host khali hai") if host.empty?
      raise bad.call("host sahi nahi hai") if host.include?("%")
      unless uri.path.nil? || uri.path.empty? || uri.path == "/"
        raise bad.call("path nahi chalega")
      end
      # Fuzz round 37 (Task 532): bound the DNS name (total
      # <=253, label 1..63, no leading/trailing hyphen) so a
      # huge host is refused instead of echoed whole into
      # the plain-http refusal. IPv6 literals skip this.
      unless host.include?(":")
        dns = host.sub(/\.\z/, "")
        # Audit25 platform L7: numeric final label is not a
        # DNS TLD (example.123; JS refuses it). A valid IPv4
        # literal stays legal.
        labels = dns.split(".")
        ipv4 = labels.length == 4 && labels.all? { |label|
          label.match?(/\A\d{1,3}\z/) && label.to_i <= 255
        }
        # Audit26 platform L3: hex-numeric final label
        # (example.0x7f) and alternative-root suffixes
        # refuse too, like webhooks.
        last_label = labels.last.to_s.downcase
        # Audit27 platform L2: next alternative roots,
        # binary/octal/scientific/plus final labels, and
        # non-canonical IPv4 spellings (leading zeros).
        ipv4 = ipv4 && labels.none? { |label|
          label.length > 1 && label.start_with?("0")
        }
        if !ipv4 && (last_label.match?(
                       /\A(?:0x[0-9a-f]*|0b[01]*|0o[0-7]*|00x[0-9a-f]+|\+[0-9]+|[0-9]+(?:e[+-]?[0-9]*)?)\z/i) ||
                     (%w[gnu zkey bazar coin emc lib ncp
                        root tor freenet ipfs p2p web3 nft x dao blockchain bitcoin sol hns kred luxe bbs chan cyb epic fur geek gopher indy libre micro neo null o oss oz parody pirate ti uu ku te velo dns glue onion-service hidden-service i2p-service garlic meshnet yggdrasil cjdns hyperboria dn42 chaosnet uucp bitnet
                        mesh ygg chaos earn pod node namespace cluster svc k8s kubernetes mesos nomad vault etcd zookeeper rabbitmq kafka redis postgres mysql mongo elasticsearch
                        avax bnb matic polygon arb base sui apt near dot ksm atom osmo inj sei tia hbar algo xtz tezos flow icp kas ton trx xrp doge ltc bch zec xmr dash fil storj sia lokinet loki snode oxen hyphanet retroshare tribler ipns libp2p multiaddr peer dweb dat hyper ssb scuttlebutt nostr npub relay matrix mastodon fediverse activitypub atproto bsky bluesky deployment ingress endpoint configmap statefulset daemonset replicaset cronjob container sidecar istio envoy linkerd memcached nats pulsar activemq artemis cassandra scylla couchdb couchbase neo4j arangodb influxdb clickhouse duckdb sqlite mariadb percona oracle sqlserver mssql db2 sybase informix firebird telekom vodafone airtel jio bsnl tplink dlink netgear asus linksys zyxel mikrotik ubiquiti unifi openwrt pfsense opnsense synology qnap mycloud seagate buffalo drobo] +
                        # Audit30 L2 next roots/services
                        # (real/public .sky/.ee/.orange/.site/
                        # .vet/.sc/.aws/.sites/.etc/.ad/.three/
                        # .o2/.tim/.act/.den/.dc/.exchange/
                        # .mail/.fly/.render/.pages legal).
                        %w[anon darknet deepweb gnunet handshake ens unstoppable ada xlm op lens farcaster warpcast lemmy kbin misskey pleroma akkoma pixelfed peertube writefreely bookwyrm funkwhale owncast jitsi nextcloud owncloud seafile syncthing resilio opensearch solr sphinx manticore typesense meilisearch algolia pinecone weaviate qdrant milvus chroma lancedb cockroach cockroachdb yugabyte tidb vitess planetscale neon supabase firebase firestore dynamodb cosmosdb spanner bigtable timescale questdb druid pinot kudu hbase accumulo janusgraph tigergraph memgraph falkordb surrealdb edgedb gel prisma drizzle hasura postgraphile graphql grpc thrift avro protobuf zeromq zmq mqtt amqp stomp xmpp sip webrtc rtsp rtmp fritz fritzbox speedport easybox connectbox homehub superhub virginmedia talktalk plusnet freebox livebox bbox sfr movistar windtre fastweb hathway excitel tikona gtpl spectra airtelxstream jiogigafiber bsnlftth mtnl railwire alliance wishnet meghbela siti fastway intra office workgroup domain forest sharepoint owa vpn remote gateway router modem firewall proxy cache smtp imap pop3 ftp sftp ssh telnet rdp vnc citrix vmware esxi vsphere hyperv proxmox xenserver openstack swarm marathon rancher openshift terraform ansible puppet chef salt jenkins gitlab github bitbucket jira confluence bamboo teamcity circleci travis azure gcp googlecloud amazonaws cloudfront azurewebsites herokuapp netlify vercel firebaseapp appspot cloudfunctions workers r2 deta railway koyeb cyclic glitch repl replit codepen jsfiddle stackblitz codesandbox gitpod turso upstash elastic hls] +
                        # Audit31 L2 service suffixes.
                        %w[
                        wpad isatap broadcasthost teredo 6to4 nat64 dns64 dhcp bootp pxe tftp nfs smb cifs afp
                        webdav caldav carddav ldap ldaps kerberos radius tacacs snmp syslog ntp mdns llmnr netbios
                        wins samba cups ipp airprint chromecast airplay dlna upnp ssdp zigbee zwave matter homekit
                        alexa smartthings hubitat homeassistant hass openhab domoticz pihole adguard unbound
                        powerdns adhoc dht bittorrent hypercore element signal telegram whatsapp threema briar
                        session simplex tox jami bigbluebutton fidonet gemini spartan nex finger whois daytime
                        chargen echo discard quote systat netstat systat2 time2] +
                        # Audit32 L2 service/device suffixes.
                        %w[
                        lpd printer scanner fax voip sips h323 mgcp rtp srtp turn stun ice dtls
                        quic capnp msgpack bson cbor soap websocket socketio postgresql mongodb
                        duplicati restic borg rsync rclone minio ceph gluster iscsi esphome tasmota
                        shelly sonoff tuya smartlife yeelight lifx nanoleaf govee wiz hue tradfri
                        ring nest arlo wyze blink eufy reolink hikvision dahua axis frigate
                        blueiris zoneminder motioneye shinobi scrypted homebridge hoobs hyperion
                        wled ledfx xlights falcon kulp] +
                        # Audit33 L2 service/device suffixes (+i2p parity).
                        %w[
                        snmptrap cast miracast bluetooth thread ifttt zapier nodered jeedom fhem
                        iobroker technitium blocky dnsmasq squid privoxy jabber irc znc mumble
                        murmur teamspeak mattermost rocket zulip bacnet modbus opcua profinet
                        ethercat canopen knx dali enocean insteon lutron crestron control4 aqara
                        mijia roomba irobot ecovacs roborock dreame lockly august schlage kwikset
                        ultraloq ecobee honeywell sensi emerson venstar aprilaire carrier trane
                        lennox goodman rheem york asustor terramaster lacie sandisk kingston
                        crucial belkin amplifi eero orbi velop deco archer nighthawk ruckus aruba
                        meraki libsql trino presto spark hadoop hdfs hive impala aerospike gitea
                        forgejo gogs sourcehut pagure phabricator gerrit appveyor concourse drone
                        woodpecker argocd flux spinnaker rundeck pulumi vagrant packer redpanda
                        airflow prefect dagster luigi supervisor monit nagios zabbix icinga sensu
                        prometheus grafana graphite telegraf victoriametrics thanos tempo jaeger
                        zipkin splunk graylog fluentd fluentbit logstash kibana filebeat metricbeat
                        dovecot postfix exim sendmail zimbra mailcow mailu modoboa iredmail
                        exchange autodiscover activesync onedrive openmeetings gotomeeting
                        bluejeans chime roku firetv appletv androidtv googletv shield mibox i2p
                        # Audit34 L2 service/device suffixes (docker stays SDK LAN, webhook refuses).
                        wemo kasa tapo meross switchbot amcrest lorex swann hanwha uniview tiandy
                        geovision vivotek mobotix pelco avigilon milestone genetec fortinet
                        fortigate paloalto sonicwall watchguard sophos checkpoint juniper cisco
                        arista canon epson brother lexmark ricoh xerox kyocera konica zebra
                        datalogic cognex keyence wago beckhoff abb schneider rockwell omron fanuc
                        kuka yaskawa dobot vespa riak leveldb rocksdb snowflake bigquery redshift
                        databricks kinesis pubsub eventhub servicebus sqs sns coap podman
                        containerd portainer helm kustomize skaffold buildkite earthly dagger bazel
                        gradle maven nuget npm yarn pnpm bun deno datadog newrelic dynatrace
                        appdynamics sumologic loggly papertrail vector sentry rollbar bugsnag
                        honeybadger logrocket fullstory hotjar mixpanel amplitude segment heap
                        pendo slack discord guilded revolt wire viber wechat kakao zalo plex
                        jellyfin emby kodi vlc ffmpeg obs twitch youtube vimeo bilibili kick rumble
                        navidrome airsonic subsonic mopidy volumio sonos bose denon marantz yamaha
                        # Audit35 L2 service/device suffixes.
                        homey vera fibaro aeotec zooz inovelli
                        caseta leviton geeni feit cync sony
                        jvc kenwood integra anthem arcam nad
                        cambridge rotel parasound emotiva svs klipsch
                        polk paradigm focal kef elac wharfedale
                        tannoy harbeth spendor proac atc pmc
                        genelec krk mackie presonus behringer focusrite
                        motu rme antelope audient ssl neve
                        hassio lexar adata corsair edgerouter edgeswitch
                        airmax airfiber nanostation routeros chr omada
                        vigi readynas rog zenwifi lyra covr
                        nebula multy engenius cambium cnmaestro cnwave
                        epmp radwin siklu etherhaul wireguard pritunl
                        outline shadowsocks v2ray xray trojan hysteria
                        tuic naiveproxy singbox clash mihomo surge
                        quantumult loon stash shadowrocket openvpnas fortimanager
                        fortianalyzer panorama prismaaccess gskill teamgroup pny
                        western-digital definitive bowers wilkins qacoustics monitor-audio
                        adam-audio universal-audio apollo empirical-labs distressor pultec
                        fairchild hanwha-techwin samsung
                        onkyo pioneer jbl
                        # Audit36 L2 service/device + LAN/alt-root suffixes.
                        sengled ewelink loxone savant elan urc rti alarmdotcom adt vivint
                        simplisafe wisenet idis exacq nightowl zmodo resideo daikin mitsubishi
                        fujitsu haier midea gree aux hisense tcl vizio harman devialet naim
                        linn bluesound wiim auralic lumin ddwrt untangle barracuda extreme
                        brocade dell hpe lenovo supermicro gigabyte asrock msi evga zotac
                        sapphire xfx powercolor lg bosch panasonic toshiba hitachi priv home
                        lan local internal intranet corp arpa onion bit eth crypto zil wallet
                        private localdomain
                        ]).include?(last_label))
          raise bad.call("host sahi nahi hai")
        end
        if !ipv4 && embedded_private_host?(dns)
          raise bad.call("host sahi nahi hai")
        end
        if !ipv4 && audit37_host_blocked?(dns)
          raise bad.call("host sahi nahi hai")
        end
        if dns.length > 253 ||
           dns.split(".").any? { |label|
             # Audit24 L6: underscore hosts refuse (JS/Python parity).
             label.empty? || label.length > 63 ||
               # Audit28 platform L2: LDH labels only.
               !label.match?(/\A[A-Za-z0-9-]+\z/) ||
               label.include?("_") ||
               label.start_with?("-") || label.end_with?("-")
           }
          raise bad.call("host sahi nahi hai")
        end
      end

      port = begin
        uri.port
      rescue URI::InvalidComponentError
        raise bad.call("host/port sahi nahi hai")
      end
      # URI#port fills in the scheme default; only keep an
      # explicitly written port in the origin.
      explicit_port = base_url.match?(%r{\Ahttps?://(?:\[[^\]]+\]|[^/:]+):\d+/?\z}i)
      # Audit24 L6: explicit port range, port 0 included
      # (JS/Python parity); URI#port alone kept :0.
      if explicit_port && !(1..65_535).cover?(port)
        raise bad.call("host/port sahi nahi hai")
      end
      if scheme == "http" && !loopback_host?(host)
        raise GharBase.validation_error(
          "base_url http://#{host} loopback nahi hai -- password/" \
          "session/API key cleartext jayenge. https use karo, ya " \
          "server isi machine par hai to http://127.0.0.1 / " \
          "http://localhost / http://[::1] use karo / plain http " \
          "is loopback-only; use https for #{host}")
      end
      host_display = host.include?(":") ? "[#{host}]" : host
      origin = "#{scheme}://#{host_display}"
      origin += ":#{port}" if explicit_port
      [origin, scheme, host]
    end

    # Token/API-key values must not inject cookies/headers (M2):
    # no ';', whitespace or control characters.
    def check_secret_value(value, what)
      unless value.is_a?(String) && !value.empty? &&
             !value.match?(/[;\s\x00-\x1f\x7f]/)
        raise GharBase.validation_error(
          "#{what} khali nahi ho sakta aur usme ';' ya whitespace " \
          "nahi chalega / #{what} must be a non-empty string " \
          "without ';' or whitespace")
      end
      value
    end

    # RFC 6265 path-match: /admin matches /admin/x, not
    # /administrator.
    def cookie_path_matches?(cookie_path, request_path)
      return true if cookie_path.nil? || cookie_path.empty? ||
                     cookie_path == "/"
      return true if request_path == cookie_path

      request_path.start_with?(cookie_path) &&
        (cookie_path.end_with?("/") ||
         request_path[cookie_path.length] == "/")
    end

    def filter_parts(item)
      if item.is_a?(Hash)
        column = item["column"] || item[:column]
        op = item["op"] || item[:op]
        value = item.key?("value") ? item["value"] : item[:value]
        [column, op.to_s, value]
      elsif item.is_a?(Array) && item.length == 3
        [item[0], item[1].to_s, item[2]]
      else
        raise GharBase.validation_error(
          "Filter [column, operator, value] hona chahiye: #{item.inspect}")
      end
    end

    def user_from(data)
      data.is_a?(Hash) ? (data["user"] || data) : data
    end

    def int_header(headers, name)
      value = headers[name]
      value.nil? ? nil : Integer(value)
    rescue ArgumentError
      nil
    end

    # -- auth state -----------------------------------------------------

    def clear_auth_state(clear_api_key: false)
      @mutex.synchronize do
        @cookies = {}
        @csrf_token = nil
        @user = nil
      end
      # Audit4 M1: logout / MFA-pending must not leave the scoped
      # API key working behind a "logged out" client.
      self.clear_api_key if clear_api_key
    end

    # Caller must hold @mutex.
    def prune_cookies_locked
      now = Time.now.to_f
      @cookies.delete_if do |_name, entry|
        !entry[:expires_at].nil? && entry[:expires_at] <= now
      end
    end

    # At most one session cookie (canonical, Audit4 M2): on https
    # only __Host- when eligible, on http only the plain name.
    # Path/Secure/Domain/Expires honoured; Secure plain cookies
    # also go over http loopback, __Host- never http.
    def cookie_header(request_path)
      @mutex.synchronize do
        prune_cookies_locked
        eligible = lambda do |name|
          entry = @cookies[name]
          next nil if entry.nil?
          next nil unless cookie_path_matches?(entry[:path],
                                               request_path)

          domain = entry[:domain]
          if domain && !(@host == domain ||
                         @host.end_with?(".#{domain}"))
            next nil
          end
          if name == @host_session_cookie
            next(@scheme == "https" ? entry : nil)
          end
          if entry[:secure] && @scheme != "https" &&
             !(@scheme == "http" && loopback_host?(@host))
            next nil
          end
          entry
        end
        if @scheme == "https"
          entry = eligible.call(@host_session_cookie)
          return "#{@host_session_cookie}=#{entry[:value]}" if entry
        end
        entry = eligible.call(@session_cookie)
        entry ? "#{@session_cookie}=#{entry[:value]}" : nil
      end
    end

    def capture_auth(data)
      return unless data.is_a?(Hash)

      @mutex.synchronize do
        @csrf_token = data["csrf_token"] if data["csrf_token"]
        @user = data["user"] if data["user"].is_a?(Hash)
      end
    end

    # Cookie jar (Audit4 M2): only the session cookie name and
    # its __Host- variant, only from 2xx responses (never 3xx or
    # >=400). Expires/Max-Age honoured (past/<=0/empty deletes);
    # __Host- refused unless https + Secure + Path=/ + no Domain;
    # Path/Secure/Domain honoured when sending.
    def store_cookies(response, status)
      return unless status >= 200 && status < 300

      fields = response.get_fields("set-cookie") || []
      now = Time.now.to_f
      @mutex.synchronize do
        fields.each do |raw|
          first, _sep, attr_text = raw.partition(";")
          name, _eq, value = first.partition("=")
          name = name.strip
          value = value.strip
          next unless [@session_cookie,
                       @host_session_cookie].include?(name)

          if value.length >= 2 && value.start_with?('"') &&
             value.end_with?('"')
            value = value[1...-1]
          end
          attrs = {}
          attr_text.split(";").each do |part|
            key, sep, attr_value = part.partition("=")
            key = key.strip.downcase
            next if key.empty? || attrs.key?(key)

            attrs[key] = sep.empty? ? true : attr_value.strip
          end
          expires_at = nil
          delete = value.empty?
          max_age = attrs["max-age"]
          if max_age.is_a?(String) && max_age.match?(/\A-?\d+\z/)
            if max_age.start_with?("-") ||
               max_age.gsub("0", "").empty?
              delete = true
            elsif max_age.length > 12
              expires_at = now + (10**12) # effectively permanent
            else
              expires_at = now + max_age.to_i
            end
          elsif attrs["expires"].is_a?(String)
            stamp = begin
              Time.httpdate(attrs["expires"]).to_f
            rescue ArgumentError
              nil
            end
            unless stamp.nil?
              if stamp <= now
                delete = true
              else
                expires_at = stamp
              end
            end
          end
          if delete
            @cookies.delete(name)
            next
          end
          begin
            check_secret_value(value, "session cookie")
          rescue ValidationError
            next # malformed value never enters the jar
          end
          path_attr = attrs["path"]
          path = if path_attr.is_a?(String) &&
                    path_attr.start_with?("/")
                   path_attr
                 else
                   "/"
                 end
          secure = attrs.key?("secure")
          domain = nil
          domain_attr = attrs["domain"]
          if domain_attr.is_a?(String) && !domain_attr.empty?
            domain = domain_attr.downcase.sub(/\A\.+/, "")
                                .sub(/\.\z/, "")
            next if name == @host_session_cookie # __Host- forbids Domain

            ip_like = @host.match?(/\A\d+\.\d+\.\d+\.\d+\z/) ||
                      @host.include?(":")
            if ip_like
              next if @host != domain
            elsif !(@host == domain || @host.end_with?(".#{domain}"))
              next # Domain does not cover this host
            end
          end
          if name == @host_session_cookie &&
             (@scheme != "https" || !secure || path != "/")
            next # __Host- over http / no Secure / Path != /
          end
          @cookies[name] = { value: value, path: path,
                             secure: secure, domain: domain,
                             expires_at: expires_at }
        end
      end
    end

    # Mutations need X-CSRF-Token. After session_token: resume we
    # may not have it yet; /auth/me returns it. No-op when known or
    # when clearly logged out (server will answer 401).
    def ensure_csrf
      known = @mutex.synchronize { !@csrf_token.nil? || @cookies.empty? }
      return if known

      begin
        me
      rescue Error
        nil # let the real request surface the real error
      end
    end

    def mutating?(method, path)
      return false unless %w[POST PATCH PUT DELETE].include?(method)

      !%w[/api/v1/auth/login /api/v1/auth/login/mfa
          /api/v1/setup].include?(path)
    end

    # -- HTTP plumbing --------------------------------------------------

    def build_uri(path, params = nil)
      uri = URI.parse(@base_url + path)
      if params && !params.empty?
        uri.query = URI.encode_www_form(params)
      end
      uri
    end

    def http_for(uri, timeout: @timeout)
      address = (uri.respond_to?(:hostname) ? uri.hostname : uri.host)
                .to_s.sub(/\A\[(.*)\]\z/, '\1')
      http = Net::HTTP.new(address, uri.port)
      if uri.scheme == "https"
        http.use_ssl = true
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      end
      http.open_timeout = timeout
      http.read_timeout = timeout
      http
    end

    def apply_headers(request, path, extra = {})
      request["Accept"] = "application/json"
      request["Accept-Language"] = @language
      request["User-Agent"] = "GharBase-Ruby-SDK/#{VERSION}"
      csrf = @mutex.synchronize { @csrf_token }
      cookie = cookie_header(path || "/")
      request["Cookie"] = cookie if cookie
      # The wired server (Task 33) accepts keys ONLY as
      # Authorization: Bearer and ONLY on table routes -- sending
      # it elsewhere earns 403 api_key_not_allowed_here, so scope it.
      if @api_key && path.start_with?("/api/v1/tables")
        check_secret_value(@api_key, "api_key")
        request["Authorization"] = "Bearer #{@api_key}"
      end
      request["X-CSRF-Token"] = csrf if csrf
      extra.each { |k, v| request[k] = v }
      request
    end

    def network_error(cause, code: "network")
      NetworkError.new(
        "cannot reach #{@base_url}: #{cause.class}: #{cause.message}",
        code: code,
        message_hinglish:
          "GharBase server tak nahi pahunch paye. " \
          "Server chal raha hai kya, ye check karo.")
    end

    def timeout_error(budget)
      NetworkError.new(
        "Server ne #{budget}s me jawab nahi diya / request " \
        "timed out after #{budget}s",
        code: "timeout",
        message_hinglish:
          "Server ne samay par jawab nahi diya. Kaam hua ya " \
          "nahi, dobara bhejne se pehle check karo.")
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # One raw HTTP round trip. Returns [status, body, headers]
    # where headers is a downcased-name Hash (first value wins).
    def perform(method, path, params: nil, body: nil, raw_body: nil,
                content_type: nil)
      ensure_csrf if mutating?(method, path)
      uri = build_uri(path, params)
      klass = { "GET" => Net::HTTP::Get, "POST" => Net::HTTP::Post,
                "PATCH" => Net::HTTP::Patch, "PUT" => Net::HTTP::Put,
                "DELETE" => Net::HTTP::Delete }.fetch(method)
      request = klass.new(uri)
      apply_headers(request, path)
      if !body.nil?
        request["Content-Type"] = "application/json; charset=utf-8"
        request.body = JSON.generate(body)
      elsif !raw_body.nil?
        request["Content-Type"] = content_type if content_type
        request.body = raw_body
      end
      # Audit4 M5/M6: timeout is an overall deadline for connect
      # + headers + whole body (drip-feed cannot stretch past
      # it), and the buffered body is capped. read_timeout is
      # re-armed to the remaining budget after every chunk, so a
      # blocked read also dies at the deadline.
      budget = @timeout
      deadline = monotonic + budget
      status = nil
      headers = {}
      body = "".b
      begin
        http = http_for(uri, timeout: budget)
        http.request(request) do |response|
          status = response.code.to_i
          if status >= 300 && status < 400
            # Audit4 H1: Net::HTTP redirect follow nahi karta; 3xx
            # typed error hai aur cookie store nahi hoti.
            raise ProtocolError.new(
              "server sent a redirect; refused for safety",
              code: "redirect_refused", status: status,
              message_hinglish:
                "Server ne redirect bheja; suraksha ke liye roka gaya.")
          end
          store_cookies(response, status)
          response.each_header do |name, value|
            unless headers.key?(name.downcase)
              headers[name.downcase] = value
            end
          end
          declared = headers["content-length"]
          if declared && declared.match?(/\A\d+\z/) &&
             declared.to_i > @max_response_bytes
            raise ProtocolError.new(
              "Response body #{@max_response_bytes} bytes se bada " \
              "hai / response exceeds max_response_bytes cap",
              code: "response_too_large", status: status)
          end
          response.read_body do |chunk|
            body << chunk.b
            if body.bytesize > @max_response_bytes
              raise ProtocolError.new(
                "Response body #{@max_response_bytes} bytes se " \
                "bada hai / response exceeds max_response_bytes cap",
                code: "response_too_large", status: status)
            end
            remaining = deadline - monotonic
            raise timeout_error(budget) if remaining <= 0

            http.read_timeout = remaining
          end
        end
      rescue NetworkError, ProtocolError
        raise
      rescue StandardError => e
        if monotonic >= deadline ||
           e.is_a?(Net::ReadTimeout) || e.is_a?(Net::OpenTimeout)
          raise timeout_error(budget)
        end

        raise network_error(e)
      end
      raise timeout_error(budget) if monotonic > deadline

      [status, body, headers]
    end

    def parse_envelope(raw, status)
      payload = begin
        JSON.parse(raw.dup.force_encoding(Encoding::UTF_8))
      rescue JSON::ParserError, EncodingError
        nil
      end
      unless payload.is_a?(Hash) && payload.key?("ok")
        if status >= 400
          raise GharBase.error_from_envelope(status, nil)
        end

        raise ProtocolError.new(
          "Server ne JSON envelope nahi bheja (HTTP #{status})",
          status: status)
      end
      payload
    end

    def envelope_error(status, raw, response)
      payload = begin
        JSON.parse(raw.dup.force_encoding(Encoding::UTF_8))
      rescue JSON::ParserError, EncodingError
        nil
      end
      error = payload.is_a?(Hash) ? payload["error"] : nil
      GharBase.error_from_envelope(
        status, error,
        retry_after: response ? response["retry-after"] : nil)
    end

    def request_json(method, path, params: nil, body: nil)
      status, raw, headers = perform(method, path, params: params,
                                                    body: body)
      if raw.empty?
        return nil if status >= 200 && status < 300

        raise GharBase.error_from_envelope(
          status, nil, retry_after: headers["retry-after"])
      end
      payload = parse_envelope(raw, status)
      if payload["ok"] == true
        if status >= 400
          raise ProtocolError.new(
            "Envelope ok=true lekin HTTP #{status}", status: status)
        end

        capture_auth(payload["data"])
        return payload["data"]
      end
      raise GharBase.error_from_envelope(
        status, payload["error"], retry_after: headers["retry-after"])
    end

    # Non-envelope request (file download, CSV export, upload).
    # Returns [raw_body, headers]; raises the typed envelope error
    # on HTTP >= 400. Upload success still returns its envelope
    # body for the caller to parse.
    def request_raw(method, path, params: nil, raw_body: nil,
                    content_type: nil)
      status, raw, headers = perform(method, path, params: params,
                                                    raw_body: raw_body,
                                                    content_type: content_type)
      if status >= 400
        payload = begin
          JSON.parse(raw.dup.force_encoding(Encoding::UTF_8))
        rescue JSON::ParserError, EncodingError
          nil
        end
        error = payload.is_a?(Hash) ? payload["error"] : nil
        raise GharBase.error_from_envelope(
          status, error, retry_after: headers["retry-after"])
      end
      capture_auth_from_envelope(raw)
      [raw, headers]
    end

    def capture_auth_from_envelope(raw)
      payload = JSON.parse(raw.dup.force_encoding(Encoding::UTF_8))
      capture_auth(payload["data"]) if payload.is_a?(Hash)
    rescue JSON::ParserError, EncodingError
      nil # raw bytes (download/export) are not envelopes; fine
    end

    # -- SSE parsing ------------------------------------------------------

    # Feed one SSE line; returns an Event when a blank line
    # dispatches one, else nil. State lives on the client, so use
    # one subscribe stream per Client at a time.
    def sse_feed(line)
      @sse_name ||= "message"
      @sse_data ||= []
      @sse_bytes ||= 0
      @sse_bytes += line.bytesize + 1
      if @sse_bytes > @max_sse_event_bytes
        raise ProtocolError.new(
          "SSE event #{@max_sse_event_bytes} bytes se bada hai / " \
          "SSE event exceeds max_sse_event_bytes cap",
          code: "sse_event_too_large")
      end
      if line.empty?
        @sse_bytes = 0
        return nil if @sse_data.empty? && @sse_name == "message"

        text = @sse_data.join("\n")
        data = nil
        unless text.empty?
          data = begin
            JSON.parse(text)
          rescue JSON::ParserError
            text
          end
        end
        event = Event.new(event: @sse_name, data: data,
                          id: @sse_id, retry: @sse_retry)
        @sse_name = "message"
        @sse_data = []
        @sse_retry = nil
        return event
      end
      return nil if line.start_with?(":") # heartbeat comment

      field, _sep, value = line.partition(":")
      value = value.sub(/\A /, "")
      case field
      when "data" then @sse_data << value
      when "event" then @sse_name = value.empty? ? "message" : value
      when "id" then @sse_id = value unless value.include?("\0")
      when "retry"
        if value.match?(/\A\d+\z/)
          @sse_retry = GharBase.clamp_sse_retry(Integer(value))
        end
      end
      nil
    end
  end
end
