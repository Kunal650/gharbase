# GharBase Ruby SDK tests -- minitest (Ruby ke saath aata hai) +
# ek nakli TCP server jo asli server ke envelope/cookie/CSRF
# shapes deta hai. Asli server ke khilaf wire shapes
# ../conformance_check.py prove karta hai.
#
# Chalao:  ruby -Ilib test/gharbase_test.rb
# (Task 172 wali machine par Ruby nahi tha, isliye ye file wahan
# run nahi hui -- pehli Ruby machine par yahi pehla kadam hai.)

require "json"
require "minitest/autorun"
require "socket"
require "uri"

require_relative "../lib/gharbase"

class FakeGharBase
  attr_reader :port, :requests

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @requests = []
    @mutex = Mutex.new
    @thread = Thread.new { serve }
  end

  def stop
    @server.close
    @thread.kill
  rescue IOError
    nil
  end

  private

  def serve
    loop do
      client = @server.accept
      begin
        handle(client)
      rescue IOError, SystemCallError
        # Client went away mid-response (timeout test): keep
        # serving the next request instead of dying on EPIPE.
        begin
          client.close
        rescue IOError, SystemCallError
          nil
        end
      end
    end
  rescue IOError, Errno::EBADF
    nil
  end

  def handle(client)
    request_line = client.gets
    return client.close if request_line.nil?

    method, target, _version = request_line.split(" ", 3)
    headers = {}
    while (line = client.gets) && line != "\r\n"
      name, _sep, value = line.partition(":")
      headers[name.strip.downcase] = value.strip
    end
    length = headers["content-length"].to_i
    body = length.positive? ? client.read(length).to_s : ""
    @mutex.synchronize do
      @requests << { method: method, target: target,
                     headers: headers, body: body }
    end
    status, payload, extra = route(method, target, headers, body)
    text = { 200 => "OK", 201 => "Created", 401 => "Unauthorized",
             403 => "Forbidden", 404 => "Not Found" }[status]
    client.write "HTTP/1.1 #{status} #{text}\r\n"
    client.write "Content-Length: #{payload.bytesize}\r\n"
    client.write "Connection: close\r\n"
    extra.each do |k, v|
      Array(v).each { |one| client.write "#{k}: #{one}\r\n" }
    end
    client.write "\r\n"
    client.write payload
    client.close
  end

  def ok(data, status = 200, extra = {})
    [status, JSON.generate({ "ok" => true, "data" => data }),
     { "Content-Type" => "application/json" }.merge(extra)]
  end

  def err(status, code, message_hi)
    [status,
     JSON.generate({ "ok" => false,
                     "error" => { "code" => code,
                                  "message_hi" => message_hi,
                                  "message_en" => code } }),
     { "Content-Type" => "application/json" }]
  end

  def route(method, target, headers, body)
    path = URI.parse(target).path
    case [method, path]
    when ["GET", "/api/v1/health"]
      ok({ "status" => "ok", "service" => "gharbase" })
    when ["POST", "/api/v1/auth/login"]
      ok({ "mfa_required" => true, "challenge_token" => "chal-1",
           "expires_at" => 1_900_000_000,
           "message_hinglish" => "Ab code dalo." })
    when ["POST", "/api/v1/auth/login/mfa"]
      parsed = JSON.parse(body)
      if parsed["code"] == "123456"
        ok({ "user" => { "email" => "ram@example.com" },
             "csrf_token" => "csrf-1" }, 200,
           { "Set-Cookie" => "gb_session=sess-1; Path=/; HttpOnly" })
      else
        err(401, "mfa_invalid", "Code galat hai.")
      end
    when ["GET", "/api/v1/auth/me"]
      if headers["cookie"].to_s.include?("gb_session=sess-1")
        ok({ "user" => { "email" => "ram@example.com" },
             "csrf_token" => "csrf-1" })
      else
        err(401, "unauthenticated", "Pehle login karo.")
      end
    when ["POST", "/api/v1/tables/kitabein/rows"]
      unless headers["x-csrf-token"] == "csrf-1"
        return err(403, "csrf", "CSRF token galat hai.")
      end

      ok({ "row" => { "id" => 1 }.merge(JSON.parse(body)) }, 201)
    when ["GET", "/api/v1/tables/kitabein/rows"]
      ok({ "rows" => [{ "id" => 1, "title" => "पुस्तक भंडार" }],
           "limit" => 50, "offset" => 0, "total" => 1,
           "next_cursor" => nil })
    when ["POST", "/api/v1/auth/logout"]
      ok({})
    when ["GET", "/api/v1/tables/cookiejar/rows"]
      ok({ "rows" => [], "next_cursor" => nil }, 200,
         { "Set-Cookie" => ["other=evil; Path=/",
                            "gb_session=good-1; Path=/; HttpOnly",
                            "__Host-gb_session=host-1; Path=/; Secure"] })
    when ["GET", "/api/v1/tables/cookieerror/rows"]
      [401,
       JSON.generate({ "ok" => false,
                       "error" => { "code" => "unauthenticated",
                                    "message_hi" => "Pehle login karo.",
                                    "message_en" => "unauthenticated" } }),
       { "Content-Type" => "application/json",
         "Set-Cookie" => "gb_session=evil-1; Path=/" }]
    when ["GET", "/api/v1/tables/cookiedel/rows"]
      ok({ "rows" => [], "next_cursor" => nil }, 200,
         { "Set-Cookie" => "gb_session=; Path=/; Max-Age=0" })
    when ["GET", "/api/v1/tables/slow/rows"]
      sleep 1
      ok({ "rows" => [], "next_cursor" => nil })
    when ["GET", "/api/v1/tables/gayab/rows/9"]
      err(404, "not_found", "Nahi mila.")
    when ["POST", "/api/v1/files"]
      ok({ "file" => { "id" => "f1", "filename" => "note.txt" } }, 201)
    when ["GET", "/api/v1/tables/kitabein/export.csv"]
      [200, "id,title\n1,पुस्तक भंडार\n",
       { "Content-Type" => "text/csv",
         "Content-Disposition" => 'attachment; filename="kitabein.csv"',
         "X-GharBase-Exported-Rows" => "1",
         "X-GharBase-Total-Rows" => "1",
         "X-GharBase-Truncated" => "false" }]
    when ["GET", "/api/v1/events"]
      [200,
       "retry: 999999\n" \
       "event: row.created\n" \
       "data: {\"table\":\"kitabein\",\"row\":{\"id\":1}}\n\n" \
       ": heartbeat\n\n",
       { "Content-Type" => "text/event-stream" }]
    else
      err(404, "not_found", "Nahi mila.")
    end
  end
end

class GharBaseClientTest < Minitest::Test
  def setup
    @fake = FakeGharBase.new
    @gb = GharBase::Client.new("http://127.0.0.1:#{@fake.port}")
  end

  def teardown
    @fake.stop
  end

  def login_with_mfa
    error = assert_raises(GharBase::MfaRequiredError) do
      @gb.login("ram@example.com", "mera-lamba-password")
    end
    assert_equal "chal-1", error.challenge_token
    assert_nil @gb.session_token # password se session nahi banta
    user = @gb.complete_mfa_login(error.challenge_token, "123456")
    assert_equal "ram@example.com", user["email"]
    assert_equal "sess-1", @gb.session_token
  end

  def test_health
    assert_equal "ok", @gb.health["status"]
  end

  def test_login_mfa_second_step
    login_with_mfa
    assert_equal "ram@example.com", @gb.me["email"]
  end

  def test_login_with_mfa_code_in_one_call
    user = @gb.login("ram@example.com", "mera-lamba-password",
                     mfa_code: 123_456)
    assert_equal "ram@example.com", user["email"]
  end

  def test_login_with_provider
    user = @gb.login(
      "ram@example.com", "mera-lamba-password",
      mfa_code_provider: ->(challenge) {
        assert_equal "chal-1", challenge["challenge_token"]
        "123456"
      })
    assert_equal "ram@example.com", user["email"]
  end

  def test_wrong_mfa_code_is_auth_error
    error = assert_raises(GharBase::AuthError) do
      @gb.complete_mfa_login("chal-1", "000000")
    end
    assert_equal "mfa_invalid", error.code
    assert_equal "Code galat hai.", error.message # Hindi-first
  end

  def test_insert_sends_cookie_and_csrf
    login_with_mfa
    row = @gb.insert_row("kitabein", { "title" => "पुस्तक" })
    assert_equal 1, row["id"]
    sent = @fake.requests.last
    assert_equal "csrf-1", sent[:headers]["x-csrf-token"]
    assert_includes sent[:headers]["cookie"], "gb_session=sess-1"
  end

  def test_search_hi_filter_encoding
    login_with_mfa
    page = @gb.search_hi("kitabein", "title", "kitab")
    assert_equal "पुस्तक भंडार", page["rows"][0]["title"]
    query = URI.decode_www_form(
      URI.parse(@fake.requests.last[:target]).query).to_h
    assert_equal 'title:search_hi:"kitab"', query["filter"]
  end

  def test_upload_is_raw_body_not_multipart
    login_with_mfa
    record = @gb.upload_file("note.txt", "namaste duniya\n")
    assert_equal "f1", record["id"]
    sent = @fake.requests.last
    assert_equal "namaste duniya\n", sent[:body]
    assert_equal "application/octet-stream",
                 sent[:headers]["content-type"]
  end

  def test_export_csv_headers
    login_with_mfa
    export = @gb.export_csv("kitabein")
    assert_equal "kitabein.csv", export["filename"]
    assert_equal 1, export["exported_rows"]
    assert_equal false, export["truncated"]
    assert_includes export["text"], "पुस्तक"
  end

  def test_subscribe_sse
    login_with_mfa
    events = []
    @gb.subscribe("kitabein") { |event| events << event }
    assert_equal 1, events.length
    assert_equal "row.created", events[0].event
    assert_equal 1, events[0].data["row"]["id"]
    assert_equal 30_000, events[0].retry # M4 clamp
    assert_equal 250, GharBase.clamp_sse_retry(1)
  end

  def test_not_found_typed_error
    error = assert_raises(GharBase::NotFoundError) do
      @gb.get_row("gayab", 9)
    end
    assert_equal 404, error.status
  end

  def test_client_side_validation
    assert_raises(GharBase::ValidationError) do
      GharBase::Client.new("ftp://example.com")
    end
    assert_raises(GharBase::ValidationError) do
      @gb.list_rows("Bura Naam!")
    end
    assert_raises(GharBase::ValidationError) do
      @gb.list_rows("kitabein", limit: 101)
    end
    assert_raises(GharBase::ValidationError) do
      @gb.list_rows("kitabein", filters: [["title", "nope", "x"]])
    end
    assert_raises(GharBase::ValidationError) do
      @gb.upload_file("evil.exe", "x")
    end
    assert_raises(GharBase::ValidationError) do
      @gb.search_hi("kitabein", "title", "  ")
    end
  end
  # Audit4 H1: redirect follow nahi hota, attacker ko kuch nahi.
  def test_redirect_refused_two_origin
    hits = []
    attacker = TCPServer.new("127.0.0.1", 0)
    a_thread = Thread.new do
      loop do
        c = attacker.accept
        hits << c.gets
        c.write "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
        c.close
      end
    rescue IOError
      nil
    end
    [301, 302, 303, 307, 308].each do |code|
      origin = TCPServer.new("127.0.0.1", 0)
      o_thread = Thread.new do
        c = origin.accept
        while (line = c.gets) && line != "\r\n"
          @len = line.split(":").last.to_i if line =~ /content-length/i
        end
        c.read(@len || 0)
        c.write "HTTP/1.1 #{code} Redirect\r\n" \
                "Location: http://127.0.0.1:#{attacker.addr[1]}/steal\r\n" \
                "Set-Cookie: gb_session=planted\r\n" \
                "Content-Length: 0\r\nConnection: close\r\n\r\n"
        c.close
      end
      gb = GharBase::Client.new("http://127.0.0.1:#{origin.addr[1]}",
                                session_token: "sess-" "raaz",
                                api_key: "key-" "raaz")
      error = assert_raises(GharBase::ProtocolError) do
        gb.login("a@example.com", "raaz-" "password")
      end
      assert_equal "redirect_refused", error.code
      assert_equal code, error.status
      refute_equal "planted", gb.session_token
      o_thread.join(2)
      origin.close
    end
    sleep 0.2
    assert_empty hits
  ensure
    attacker&.close
    a_thread&.kill
  end

  # Audit4 M3: origin only, http loopback-only, no userinfo echo.
  def test_base_url_origin_rules
    ["http://example.com",
     ["https://user", "pass@example.com"].join(":"),
     "https://example.com/path", "https://example.com?x=1",
     "https://example.com#frag", "https://exam ple.com",
     # Audit22 M3: typed IDN/deviation hosts refuse; xn-- below.
     "https://\u212a.example.com", "https://fa\u00df.example.com",
     "https://m\u00fcnchen.de",
     # Audit28 M2: Cherokee/Adlam/Old Hungarian, format
     # char, leading combining, RTL+digit, unicode-digit
     # hosts refuse (all non-ASCII typed hosts do here).
     "https://\u13a0\u00fc.example.com",
     "https://\u{1e900}\u00fc.example.com",
     "https://\u{10c80}\u00fc.example.com",
     "https://a\u0600\u00fc.example.com",
     "https://\u0301\u00fc.example.com",
     "https://\u05d01.example.com",
     "https://\u0661a.example.com",
     "https://x.\u0967\u0968\u0969",
     # Audit24 L6 parity vectors.
     "https://bad_host.example.com", "https://@example.com",
     "https://example.com:0",
     # Audit25 L7 parity vectors.
     "https://example.123", "https://example.com..",
     # Audit26 L3: hex TLD + alternative roots.
     "https://example.0x7f", "https://x.gnu",
     "https://x.root",
     # Audit27 L2: next alt roots + numeric final labels.
     "https://x.tor", "https://x.ipfs", "https://x.dao",
     "https://x.0b111", "https://x.0o177", "https://x.1e3",
     "https://x.+123", "https://x.0x", "https://x.00x7f",
     "https://0177.0.0.1",
     # Audit28 L2: next suffixes, sslip/nip, resolver
     # hosts, LDH punctuation.
     "https://x.mesh", "https://x.ygg", "https://x.chaos",
     "https://x.earn", "https://x.pod", "https://x.node",
     "https://x.namespace", "https://x.cluster", "https://x.svc.cluster",
     "https://x.zookeeper", "https://x.rabbitmq", "https://x.kafka",
     "https://x.redis", "https://x.postgres", "https://x.mysql",
     "https://x.mongo", "https://x.elasticsearch", "https://127.0.0.1.sslip.io",
     "https://169.254.169.254.sslip.io", "https://127-0-0-1.sslip.io", "https://127-0-0-1.nip.io",
     "https://10-0-0-1.sslip.io", "https://192-168-1-1.sslip.io", "https://traefik.me",
     "https://local.gd", "https://routerlogin.net", "https://tplinkwifi.net",
     "https://x.a!b", "https://x.a$b", "https://x.a|b",
     "https://x.+", "https://x.1,000",
     # Audit29 L2: next suffixes/DDNS/metadata/wildcard spellings.
     "https://x.base", "https://x.lokinet", "https://x.mastodon", "https://x.deployment",
     "https://x.memcached", "https://x.synology", "https://x.duckdns.org",
     "https://x.ngrok-free.app", "https://x.trycloudflare.com", "https://metadata.goog",
     "https://0177.0.0.1.sslip.io", "https://2130706433.sslip.io", "https://0x7f000001.sslip.io",
     "https://127.1.sslip.io", "https://127.0.0.1.xip.io",
     # Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
     "https://x.anon", "https://x.nextcloud", "https://x.supabase",
     "https://x.fritzbox", "https://x.intra", "https://x.vpn",
     "https://x.github", "https://x.azurewebsites", "https://x.ddnsfree.com",
     "https://x.pinggy.link", "https://x.cfargotunnel.com", "https://metadata.server",
     "https://metadata.google.com", "https://instance-data", "https://127.0.0.1.app.sslip.io",
     "https://127-0-0-1-app.sslip.io", "https://2130706433.app.sslip.io", "https://0x7f000001.app.sslip.io",
     # Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
     "https://x.wpad", "https://x.kerberos", "https://x.homeassistant", "https://x.signal",
     "https://x.fidonet", "https://x.systat2", "https://x.cloudflareaccess.com", "https://x.ts.net",
     "https://x.dyndns-home.com", "https://x.servehttp.com", "https://metadata.azure.com",
     "https://imds.azure.com", "https://instance-metadata", "https://\u{10d00}\u00fc.example.com",
     # Audit32 L2/L6: service/DDNS/metadata + next IDNA blocks.
     "https://x.lpd", "https://x.printer", "https://x.postgresql", "https://x.hikvision",
     "https://x.homebridge", "https://x.kulp", "https://x.ddnss.de", "https://x.hopto.org",
     "https://x.tplinkdns.com", "https://x.synology.me", "https://x.ngrok.dev",
     "https://x.sslip.io", "https://x.netbird.cloud", "https://x.tailscale.net",
     "https://metadata.google", "https://metadata.aliyun.com", "https://metadata.openstack.org",
     "https://ec2-metadata", "https://metadata.ecs.internal",
     "https://\u{11b60}\u00fc.example.com", "https://\u{16120}\u00fc.example.com",
     "https://\u{10960}\u00fc.example.com", "https://\u{16ea0}\u00fc.example.com",
     "https://\u{18d20}\u00fc.example.com",
     # Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
     "https://x.snmptrap", "https://x.mibox", "https://x.i2p", "https://x.crabdance.com",
     "https://x.plex.direct", "https://127.0.0.1.plex.direct", "https://metadata.oracle.com",
     "https://metadata.aws", "https://\u{620}\u00fc.example.com",
     "https://\u{16d70}\u00fc.example.com",
     # Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
     "https://x.wemo", "https://x.fortinet", "https://x.podman",
     "https://x.devtunnels.ms", "https://x.dyndns-free.com", "https://metadata.contabo.com",
     "https://metadata.gcp.cloud", "https://instance-data.cloud", "https://127.0.0.1.localho.st",
     "https://x.localho.st",
     # Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
     "https://x.homey", "https://x.wireguard", "https://x.freemyip.com", "https://metadata.gcp.network", "https://metadata.digitalocean.cloud", "https://127.0.0.1.inlets.dev",
     "https://x.sengled", "https://x.bosch", "https://x.local", "https://x.fritz.box", "https://x.no-ip.us", "https://metadata.heroku.com", "https://127.0.0.1.feste-ip.net",
     "https://x.sharp", "https://x.intel", "https://sharp", "https://x.no-ip.io", "https://x.ngrok.xyz", "https://metadata.heroku.io", "https://token.io", "https://127.0.0.1.ddns.io",
     "https://example.com\\evil.example"].each do |url|
      error = assert_raises(GharBase::ValidationError) do
        GharBase::Client.new(url)
      end
      refute_includes error.message, "user:pass"
    end
    assert_equal "https://example.com",
                 GharBase::Client.new("https://example.com/").base_url
    assert_equal "https://xn--mnchen-3ya.de",
                 GharBase::Client.new(
                   "https://xn--mnchen-3ya.de").base_url
    assert_equal "http://localhost:8765",
                 GharBase::Client.new("http://localhost:8765").base_url
    assert_equal "http://[::1]:8765",
                 GharBase::Client.new("http://[::1]:8765").base_url
    assert_equal "http://[0:0:0:0:0:0:0:1]:8765",
                 GharBase::Client.new(
                   "http://[0:0:0:0:0:0:0:1]:8765").base_url
    assert_raises(GharBase::ValidationError) do
      GharBase::Client.new("http://[2001:db8::1]:8765")
    end
  end

  # Audit4 M1: logout / MFA-required clear the API key.
  def test_api_key_cleared_on_logout_and_mfa
    key = ["gbk", "test", "190"].join("-")
    gb = GharBase::Client.new("http://127.0.0.1:#{@fake.port}",
                              api_key: key)
    gb.list_rows("kitabein")
    assert_equal "Bearer #{key}",
                 @fake.requests.last[:headers]["authorization"]
    gb.logout
    gb.list_rows("kitabein")
    assert_nil @fake.requests.last[:headers]["authorization"]

    gb.set_api_key(key)
    assert_raises(GharBase::MfaRequiredError) do
      gb.login("ram@example.com", "mera-lamba-password")
    end
    gb.list_rows("kitabein")
    assert_nil @fake.requests.last[:headers]["authorization"]
    gb.set_api_key(key)
    gb.clear_api_key
    gb.list_rows("kitabein")
    assert_nil @fake.requests.last[:headers]["authorization"]
    assert_raises(GharBase::ValidationError) { gb.set_api_key("a;b") }
    assert_raises(GharBase::ValidationError) do
      gb.set_session_token("a b")
    end
  end

  # Audit4 M2: only session cookie, only from 2xx, delete honoured,
  # __Host- refused over http, one canonical cookie sent.
  def test_cookie_jar_rules
    @gb.list_rows("cookiejar")
    assert_equal "good-1", @gb.session_token
    @gb.list_rows("kitabein")
    assert_equal "gb_session=good-1",
                 @fake.requests.last[:headers]["cookie"]
    assert_raises(GharBase::AuthError) { @gb.list_rows("cookieerror") }
    assert_equal "good-1", @gb.session_token # 401 cookie ignored
    @gb.list_rows("cookiedel")
    assert_nil @gb.session_token
  end

  # Audit4 M5/M6: overall deadline + response cap.
  def test_timeout_and_response_cap
    slow = GharBase::Client.new("http://127.0.0.1:#{@fake.port}",
                                timeout: 0.2)
    error = assert_raises(GharBase::NetworkError) do
      slow.list_rows("slow")
    end
    assert_equal "timeout", error.code
    capped = GharBase::Client.new("http://127.0.0.1:#{@fake.port}",
                                  max_response_bytes: 10)
    assert_raises(GharBase::ProtocolError) { capped.health }
    assert_raises(GharBase::ValidationError) do
      GharBase::Client.new("http://127.0.0.1:#{@fake.port}",
                           timeout: 0)
    end
    assert_raises(GharBase::ValidationError) do
      GharBase::Client.new("http://127.0.0.1:#{@fake.port}",
                           max_sse_event_bytes: 0)
    end
  end
end
