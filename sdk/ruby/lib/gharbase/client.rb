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
require "uri"

require_relative "errors"

module GharBase
  VERSION = "0.1.0"

  TABLE_RE = /\A[a-z][a-z0-9_]{0,62}\z/
  FILTER_OPS = %w[eq ne gt gte lt lte contains search search_hi
                  in is_null].freeze
  MAX_LIMIT = 100 # server hard clamp (Task 12)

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
  # other routes answer 403).
  #
  # TLS certificate verification is always on for https URLs.
  # Redirects are not followed: a 3xx is surfaced as an error
  # rather than silently re-sending credentials elsewhere.
  class Client
    attr_reader :base_url, :user

    def initialize(base_url, timeout: 15, session_token: nil,
                   session_cookie: "gb_session", api_key: nil,
                   language: "hi")
      uri = begin
        URI.parse(base_url.to_s)
      rescue URI::InvalidURIError
        nil
      end
      if uri.nil? || !%w[http https].include?(uri.scheme) ||
         uri.host.nil? || uri.host.empty?
        raise GharBase.validation_error(
          "base_url http(s)://host[:port] hona chahiye, mila #{base_url.inspect}")
      end
      @base_url = base_url.to_s.sub(%r{/+\z}, "")
      @timeout = timeout
      @session_cookie = session_cookie
      @api_key = api_key
      @language = language
      @cookies = {}
      @csrf_token = nil
      @user = nil
      @mutex = Mutex.new
      @cookies[session_cookie] = session_token if session_token
    end

    # Current session token (for resume via session_token:), or nil
    # when logged out. Treat it like a password.
    def session_token
      @mutex.synchronize do
        @cookies[@session_cookie] || @cookies["__Host-#{@session_cookie}"]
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
      # No session was minted; drop any stale local auth so it
      # cannot be mistaken for this pending login.
      clear_auth_state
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

    # Log out server-side and drop local cookies/CSRF (always,
    # even if the request fails).
    def logout
      begin
        request_json("POST", "/api/v1/auth/logout", body: {})
      ensure
        clear_auth_state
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
                              owner_only: nil)
      check_table(name)
      body = {}
      body["read_rule"] = read_rule unless read_rule.nil?
      body["write_rule"] = write_rule unless write_rule.nil?
      body["owner_only"] = owner_only unless owner_only.nil?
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
    def each_row(table, page_size: MAX_LIMIT, **kwargs)
      check_pagination(page_size, 0)
      if page_size.nil?
        raise GharBase.validation_error("page_size 1..#{MAX_LIMIT} ka Integer ho")
      end
      return enum_for(:each_row, table, page_size: page_size, **kwargs) unless block_given?

      offset = kwargs.delete(:offset) || 0
      cursor = kwargs.delete(:cursor)
      loop do
        page = list_rows(table, limit: page_size, offset: offset,
                                cursor: cursor, **kwargs)
        rows = page.is_a?(Hash) ? (page["rows"] || []) : []
        rows.each { |row| yield row }
        break if rows.empty?

        cursor = page.is_a?(Hash) ? page["next_cursor"] : nil
        if cursor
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
    def create_webhook(name, url, events: nil, tables: nil, fields: nil)
      body = { "name" => name, "url" => url }
      body["events"] = events unless events.nil?
      body["tables"] = tables unless tables.nil?
      body["fields"] = fields unless fields.nil?
      request_json("POST", "/api/v1/webhooks", body: body)
    end

    # {"webhook", "deliveries"} for one endpoint (admin).
    def get_webhook(webhook_id)
      request_json("GET", "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}")
    end

    # Patch name/url/events/tables/fields/enabled (admin). Unknown
    # keys are refused client-side. Returns the endpoint.
    def update_webhook(webhook_id, changes)
      allowed = %w[name url events tables fields enabled]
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

    def delete_webhook(webhook_id)
      request_json(
        "DELETE", "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}")
    end

    # New signing secret, shown once; the old one stops
    # immediately. Returns {"webhook", "signing_secret", ...}.
    def rotate_webhook_secret(webhook_id)
      request_json(
        "POST",
        "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}/rotate-secret",
        body: {})
    end

    # Enqueue a test delivery and make one bounded attempt now;
    # returns {"delivery" => {...}} (failures stay queued). On an
    # enabled endpoint this is a real delivery attempt to the
    # configured URL.
    def test_webhook(webhook_id)
      request_json(
        "POST",
        "/api/v1/webhooks/#{check_id(webhook_id, 'webhook id')}/test",
        body: {})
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
    def upload_file_from_path(path, filename: nil)
      upload_file(filename || File.basename(path.to_s),
                  File.binread(path.to_s))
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

    # Download into dest path (mode 0600); returns the path.
    def download_to(file_id, dest)
      content = download_file(file_id)
      File.open(dest.to_s, "wb", 0o600) { |f| f.write(content) }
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
    # timeout: bounds the read (nil = stream is long-lived, the
    # default). Without a block, returns an Enumerator -- note it
    # still opens the connection only when enumerated.
    def subscribe(table, timeout: nil)
      check_table(table)
      unless block_given?
        return enum_for(:subscribe, table, timeout: timeout)
      end

      @sse_name = "message"
      @sse_data = []
      @sse_id = nil
      @sse_retry = nil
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
          store_cookies(response)
          if status >= 400
            raw = response.read_body.to_s
            raise envelope_error(status, raw, response)
          end
          buffer = "".b
          response.read_body do |chunk|
            buffer << chunk.b
            while (index = buffer.index("\n"))
              line = buffer.slice!(0, index + 1)
                           .force_encoding(Encoding::UTF_8)
                           .sub(/\r?\n\z/, "")
              event = sse_feed(line)
              yield event if event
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

    def clear_auth_state
      @mutex.synchronize do
        @cookies = {}
        @csrf_token = nil
        @user = nil
      end
    end

    def capture_auth(data)
      return unless data.is_a?(Hash)

      @mutex.synchronize do
        @csrf_token = data["csrf_token"] if data["csrf_token"]
        @user = data["user"] if data["user"].is_a?(Hash)
      end
    end

    def store_cookies(response)
      fields = response.get_fields("set-cookie") || []
      @mutex.synchronize do
        fields.each do |raw|
          first, _sep, attrs = raw.partition(";")
          name, _eq, value = first.partition("=")
          name = name.strip
          value = value.strip
          next if name.empty?

          if value.empty? ||
             attrs.downcase.gsub(" ", "").include?("max-age=0")
            @cookies.delete(name)
          else
            @cookies[name] = value
          end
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
      http = Net::HTTP.new(uri.host, uri.port)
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
      cookies, csrf = @mutex.synchronize { [@cookies.dup, @csrf_token] }
      unless cookies.empty?
        request["Cookie"] =
          cookies.map { |k, v| "#{k}=#{v}" }.join("; ")
      end
      # The wired server (Task 33) accepts keys ONLY as
      # Authorization: Bearer and ONLY on table routes -- sending
      # it elsewhere earns 403 api_key_not_allowed_here, so scope it.
      if @api_key && path.start_with?("/api/v1/tables")
        request["Authorization"] = "Bearer #{@api_key}"
      end
      request["X-CSRF-Token"] = csrf if csrf
      extra.each { |k, v| request[k] = v }
      request
    end

    def network_error(cause)
      NetworkError.new(
        "cannot reach #{@base_url}: #{cause.class}: #{cause.message}",
        code: "network",
        message_hinglish:
          "GharBase server tak nahi pahunch paye. " \
          "Server chal raha hai kya, ye check karo.")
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
      begin
        response = http_for(uri).request(request)
      rescue StandardError => e
        raise network_error(e)
      end
      status = response.code.to_i
      if status >= 300 && status < 400
        # Audit4 H1: Net::HTTP redirect follow nahi karta; 3xx ko
        # typed error banao aur cookie store mat karo.
        raise ProtocolError.new(
          "server sent a redirect; refused for safety",
          code: "redirect_refused", status: status,
          message_hinglish:
            "Server ne redirect bheja; suraksha ke liye roka gaya.")
      end
      store_cookies(response)
      headers = {}
      response.each_header do |name, value|
        headers[name.downcase] = value unless headers.key?(name.downcase)
      end
      [status, response.body.to_s, headers]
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
      if line.empty?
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
        @sse_retry = Integer(value) if value.match?(/\A\d+\z/)
      end
      nil
    end
  end
end
