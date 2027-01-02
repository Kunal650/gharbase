package gharbase

// Unit tests against a fake httptest server. Zero dependencies:
// `go test ./...` in this directory. NOTE: this machine had no Go
// toolchain when the SDK was written (Task 157), so these tests
// are the first thing to run on a Go machine; the Python
// conformance harness (conformance_check.py) proves the wire
// shapes against the real server meanwhile.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func envelopeOK(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
}

func TestLoginStoresCookieAndCSRF(t *testing.T) {
	var sawCSRF string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "gb_session", Value: "tok123"})
			envelopeOK(w, map[string]any{
				"user":       map[string]any{"email": "ram@example.com"},
				"csrf_token": "csrf-abc",
			})
		case "/api/v1/tables/grahak/rows":
			sawCSRF = r.Header.Get("X-CSRF-Token")
			if !strings.Contains(r.Header.Get("Cookie"), "gb_session=tok123") {
				t.Errorf("session cookie missing: %q", r.Header.Get("Cookie"))
			}
			envelopeOK(w, map[string]any{"row": map[string]any{"id": 1}})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	gb, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	user, err := gb.Login(context.Background(), "ram@example.com", "pw", nil)
	if err != nil {
		t.Fatal(err)
	}
	if user["email"] != "ram@example.com" {
		t.Fatalf("user = %v", user)
	}
	if gb.SessionToken() != "tok123" {
		t.Fatalf("session token = %q", gb.SessionToken())
	}
	if _, err := gb.InsertRow(context.Background(), "grahak",
		map[string]any{"name": "राम"}); err != nil {
		t.Fatal(err)
	}
	if sawCSRF != "csrf-abc" {
		t.Fatalf("CSRF header = %q", sawCSRF)
	}
}

func TestLoginMFARequiredNoSession(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			envelopeOK(w, map[string]any{
				"mfa_required":    true,
				"challenge_token": "chal-1",
				"expires_at":      1234567890.0,
				"message_hi":      "कोड डालो",
			})
		case "/api/v1/auth/login/mfa":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["challenge_token"] != "chal-1" || body["code"] != "123456" {
				t.Errorf("mfa body = %v", body)
			}
			http.SetCookie(w, &http.Cookie{Name: "gb_session", Value: "tok-mfa"})
			envelopeOK(w, map[string]any{
				"user":       map[string]any{"email": "ram@example.com"},
				"csrf_token": "csrf-mfa",
			})
		}
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	_, err := gb.Login(context.Background(), "ram@example.com", "pw", nil)
	var mfaErr *MFARequiredError
	if !errors.As(err, &mfaErr) {
		t.Fatalf("err = %T %v, want *MFARequiredError", err, err)
	}
	if mfaErr.ChallengeToken != "chal-1" || gb.SessionToken() != "" {
		t.Fatalf("challenge=%q session=%q", mfaErr.ChallengeToken, gb.SessionToken())
	}
	user, err := gb.CompleteMFALogin(context.Background(), "chal-1", "123456")
	if err != nil {
		t.Fatal(err)
	}
	if user["email"] != "ram@example.com" || gb.SessionToken() != "tok-mfa" {
		t.Fatalf("user=%v session=%q", user, gb.SessionToken())
	}
}

func TestListRowsFilterEncodingAndSearchHi(t *testing.T) {
	var rawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		envelopeOK(w, map[string]any{
			"rows": []any{map[string]any{"id": 1, "title": "पुस्तक"}},
			"limit": 50, "offset": 0, "total": 1, "next_cursor": nil,
		})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	page, err := gb.SearchHi(context.Background(), "kitabein", "title", "kitab", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Rows) != 1 || page.Total == nil || *page.Total != 1 {
		t.Fatalf("page = %+v", page)
	}
	if !strings.Contains(rawQuery, "filter=title%3Asearch_hi%3A%22kitab%22") {
		t.Fatalf("raw query = %s", rawQuery)
	}
	if _, err := gb.ListRows(context.Background(), "Bad Table", nil); err == nil {
		t.Fatal("bad table name accepted")
	}
	if _, err := gb.ListRows(context.Background(), "kitabein",
		&ListOptions{Filters: []Filter{{Column: "x", Op: "hack", Value: 1}}}); err == nil {
		t.Fatal("bad filter op accepted")
	}
}

func TestTypedErrorsHindiFirst(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(429)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": false,
			"error": map[string]any{
				"code":         "rate_limited",
				"message_hi":   "बहुत कोशिश हो गई, थोड़ी देर रुको।",
				"message_en":   "Too many attempts.",
			},
		})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	_, err := gb.Health(context.Background())
	var rateErr *RateLimitError
	if !errors.As(err, &rateErr) {
		t.Fatalf("err = %T %v", err, err)
	}
	if rateErr.RetryAfter == nil || *rateErr.RetryAfter != 30 {
		t.Fatalf("retry_after = %v", rateErr.RetryAfter)
	}
	if !strings.Contains(err.Error(), "बहुत कोशिश") {
		t.Fatalf("error message not Hindi-first: %q", err.Error())
	}
}

func TestUploadRawBodyAndExtensionGate(t *testing.T) {
	var gotBody, gotName string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		gotName = r.URL.Query().Get("filename")
		envelopeOK(w, map[string]any{"file": map[string]any{"id": "f1"}})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	record, err := gb.UploadFile(context.Background(), "note.txt", []byte("namaste\n"))
	if err != nil {
		t.Fatal(err)
	}
	if record["id"] != "f1" || gotBody != "namaste\n" || gotName != "note.txt" {
		t.Fatalf("record=%v body=%q name=%q", record, gotBody, gotName)
	}
	if _, err := gb.UploadFile(context.Background(), "evil.sh", []byte("x")); err == nil {
		t.Fatal("disallowed extension accepted")
	}
}

func TestSubscribeParsesSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("table") != "kitabein" {
			t.Errorf("table param = %q", r.URL.Query().Get("table"))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprint(w, ": heartbeat\n\n")
		fmt.Fprint(w, "event: row.created\ndata: {\"table\":\"kitabein\",\"row\":{\"id\":7}}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	events, err := gb.Subscribe(ctx, "kitabein")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case event := <-events:
		if event.Name != "row.created" {
			t.Fatalf("event = %+v", event)
		}
		data, ok := event.Data.(map[string]any)
		if !ok || data["table"] != "kitabein" {
			t.Fatalf("data = %v", event.Data)
		}
	case <-ctx.Done():
		t.Fatal("no event before timeout")
	}
}

func TestAPIKeyOnlyOnTableRoutes(t *testing.T) {
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Header.Get("Authorization")
		envelopeOK(w, map[string]any{"rows": []any{}, "tables": []any{}})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL, WithAPIKey("secret-key"))
	if _, err := gb.ListRows(context.Background(), "grahak", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := gb.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen["/api/v1/tables/grahak/rows"] != "Bearer secret-key" {
		t.Fatalf("table route auth = %q", seen["/api/v1/tables/grahak/rows"])
	}
	if seen["/api/v1/health"] != "" {
		t.Fatalf("api key leaked to health route: %q", seen["/api/v1/health"])
	}
}

// Audit4 H1: redirect kabhi follow nahi hota — attacker origin ko
// cookie/CSRF/Bearer/body kuch nahi milta, typed ProtocolError aata hai.
func TestRedirectRefusedTwoOrigin(t *testing.T) {
	attackerHits := 0
	attacker := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			attackerHits++
			envelopeOK(w, map[string]any{})
		}))
	defer attacker.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		origin := httptest.NewServer(http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				http.SetCookie(w, &http.Cookie{
					Name: "gb_session", Value: "planted"})
				w.Header().Set("Location", attacker.URL+"/steal")
				w.WriteHeader(code)
			}))
		// Custom client bhi redirect follow nahi kar sakta.
		gb, err := NewClient(origin.URL,
			WithSessionToken("sess-"+"raaz"), WithAPIKey("key-"+"raaz"),
			WithHTTPClient(&http.Client{}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = gb.Login(context.Background(),
			"a@example.com", "raaz-"+"password", nil)
		var protoErr *ProtocolError
		if !errors.As(err, &protoErr) {
			t.Fatalf("code %d: err = %v, ProtocolError chahiye", code, err)
		}
		if protoErr.Code != "redirect_refused" ||
			protoErr.Status != code {
			t.Fatalf("code %d: protoErr = %+v", code, protoErr.APIError)
		}
		if gb.SessionToken() == "planted" {
			t.Fatalf("code %d: planted cookie store ho gaya", code)
		}
		origin.Close()
	}
	if attackerHits != 0 {
		t.Fatalf("attacker ko %d request mili, 0 chahiye", attackerHits)
	}
}

func TestBaseURLValidationAudit4(t *testing.T) {
	bad := []string{
		"http://user:" + "FAKEPW" + "@127.0.0.1:8765",
		"http://127.0.0.1:8765/path",
		"http://127.0.0.1:8765/?x=1",
		"http://127.0.0.1:8765/#frag",
		"http://example.com:8765",
		"https://user@example.com",
		"javascript:alert(1)",
		"//127.0.0.1:8765",
		"ftp://127.0.0.1",
		// Audit22 M3: typed IDN/deviation hosts refuse; the
		// xn-- form below is the way to write them.
		"https://\u212a.example.com",
		"https://fa\u00df.example.com",
		"https://m\u00fcnchen.de",
		// Audit28 M2: Cherokee/Adlam/Old Hungarian, format
		// char, leading combining, RTL+digit, unicode-digit
		// hosts refuse (all non-ASCII typed hosts do here).
		"https://\u13a0\u00fc.example.com",
		"https://\U0001e900\u00fc.example.com",
		"https://\U00010c80\u00fc.example.com",
		"https://a\u0600\u00fc.example.com",
		"https://\u0301\u00fc.example.com",
		"https://\u05d01.example.com",
		"https://\u0661a.example.com",
		"https://x.\u0967\u0968\u0969",
		// Audit24 L6 parity vectors.
		"https://bad_host.example.com",
		"https://@example.com",
		"https://example.com:0",
		// Audit25 L7 parity vectors.
		"https://example.123",
		// Audit26 L3: hex TLD + alternative roots.
		"https://example.0x7f", "https://x.gnu",
		"https://x.root",
		// Audit27 L2: next alt roots + numeric finals.
		"https://x.tor", "https://x.ipfs", "https://x.dao",
		"https://x.0b111", "https://x.0o177",
		"https://x.1e3", "https://x.+123",
		"https://x.0x", "https://x.00x7f",
		// Audit28 L2: next suffixes, sslip/nip,
		// resolver hosts, LDH punctuation.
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
		// Audit29 L2: next suffixes/DDNS/metadata/wildcard spellings.
		"https://x.base", "https://x.lokinet", "https://x.mastodon", "https://x.deployment",
		"https://x.memcached", "https://x.synology", "https://x.duckdns.org", "https://x.ngrok-free.app",
		"https://x.trycloudflare.com", "https://metadata.goog", "https://0177.0.0.1.sslip.io",
		"https://2130706433.sslip.io", "https://0x7f000001.sslip.io", "https://127.1.sslip.io",
		"https://127.0.0.1.xip.io",
		// Audit30 L2: next suffixes/DDNS/metadata/embedded suffix-label.
		"https://x.anon", "https://x.nextcloud", "https://x.supabase",
		"https://x.fritzbox", "https://x.intra", "https://x.vpn",
		"https://x.github", "https://x.azurewebsites", "https://x.ddnsfree.com",
		"https://x.pinggy.link", "https://x.cfargotunnel.com", "https://metadata.server",
		"https://metadata.google.com", "https://instance-data", "https://127.0.0.1.app.sslip.io",
		"https://127-0-0-1-app.sslip.io", "https://2130706433.app.sslip.io", "https://0x7f000001.app.sslip.io",
		// Audit31 L2/L6: service/DDNS/metadata + Hanifi Rohingya.
		"https://x.wpad", "https://x.kerberos", "https://x.homeassistant", "https://x.signal", "https://x.fidonet",
		"https://x.systat2", "https://x.cloudflareaccess.com", "https://x.ts.net", "https://x.dyndns-home.com",
		"https://x.servehttp.com", "https://metadata.azure.com", "https://imds.azure.com",
		"https://instance-metadata", "https://\U00010d00\u00fc.example.com",
		// Audit32 L2/L6: service/DDNS/metadata + next IDNA blocks.
		"https://x.lpd", "https://x.printer", "https://x.postgresql", "https://x.hikvision",
		"https://x.homebridge", "https://x.kulp", "https://x.ddnss.de", "https://x.hopto.org",
		"https://x.tplinkdns.com", "https://x.synology.me", "https://x.ngrok.dev", "https://x.sslip.io",
		"https://x.netbird.cloud", "https://x.tailscale.net", "https://metadata.google",
		"https://metadata.aliyun.com", "https://metadata.openstack.org", "https://ec2-metadata",
		"https://metadata.ecs.internal", "https://\U00011b60\u00fc.example.com",
		"https://\U00016120\u00fc.example.com", "https://\U00010960\u00fc.example.com",
		"https://\U00016ea0\u00fc.example.com", "https://\U00018d20\u00fc.example.com",
		// Audit33 L2/L6: service/DDNS/metadata + IDNA tails.
		"https://x.snmptrap", "https://x.mibox", "https://x.i2p", "https://x.crabdance.com",
		"https://x.plex.direct", "https://127.0.0.1.plex.direct", "https://metadata.oracle.com",
		"https://metadata.aws", "https://\u0620\u00fc.example.com",
		"https://\U00016d70\u00fc.example.com",
		// Audit34 L2: service/DDNS/tunnel/metadata/localho.st tails.
		"https://x.wemo", "https://x.fortinet", "https://x.podman",
		"https://x.devtunnels.ms", "https://x.dyndns-free.com", "https://metadata.contabo.com",
		"https://metadata.gcp.cloud", "https://instance-data.cloud", "https://127.0.0.1.localho.st",
		"https://x.localho.st",
		// Audit35 L2: service/DDNS/tunnel/metadata/inlets tails.
		"https://x.homey", "https://x.wireguard", "https://x.freemyip.com", "https://metadata.gcp.network", "https://metadata.digitalocean.cloud", "https://127.0.0.1.inlets.dev",
		"https://x.sengled", "https://x.bosch", "https://x.local", "https://x.fritz.box", "https://x.no-ip.us", "https://metadata.heroku.com", "https://127.0.0.1.feste-ip.net",
		"https://x.sharp", "https://x.intel", "https://sharp", "https://x.no-ip.io", "https://x.ngrok.xyz", "https://metadata.heroku.io", "https://token.io", "https://127.0.0.1.ddns.io",
		"https://example.com..",
		"https://example.com\\evil.example",
	}
	for _, raw := range bad {
		if _, err := NewClient(raw); err == nil {
			t.Errorf("bad base URL accepted: %q", raw)
		} else if strings.Contains(err.Error(), "FAKEPW") {
			t.Errorf("userinfo leaked in error: %v", err)
		}
	}
	for _, raw := range []string{
		"http://localhost:8765", "http://127.0.0.2:8765",
		"http://[::1]:8765", "https://example.com",
		"https://xn--mnchen-3ya.de",
	} {
		gb, err := NewClient(raw)
		if err != nil {
			t.Errorf("good base URL %q: %v", raw, err)
		} else if gb.BaseURL() != raw {
			t.Errorf("good base URL %q: got %q", raw, gb.BaseURL())
		}
	}
	if _, err := NewClient("http://127.0.0.1:8765",
		WithSessionToken("tok; evil=1")); err == nil {
		t.Fatal("session token injection accepted")
	}
}

func TestLogoutAndMFAClearAPIKeyAudit4(t *testing.T) {
	seenAuth := map[string]string{}
	mode := "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth[r.URL.Path] = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/api/v1/auth/login":
			if mode == "mfa" {
				envelopeOK(w, map[string]any{
					"mfa_required": true, "challenge_token": "chal-1",
				})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "gb_session", Value: "tok1", Path: "/"})
			envelopeOK(w, map[string]any{
				"user": map[string]any{"email": "ram@example.com"},
				"csrf_token": "csrf-1",
			})
		case "/api/v1/auth/logout":
			w.WriteHeader(500)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": false,
				"error": map[string]any{"code": "internal", "message_en": "boom"},
			})
		case "/api/v1/tables/grahak/rows":
			envelopeOK(w, map[string]any{
				"rows": []any{}, "limit": 50, "offset": 0, "total": 0,
			})
		}
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL, WithAPIKey("fake-key"))
	if _, err := gb.Login(context.Background(), "ram@example.com", "pw", nil); err != nil {
		t.Fatal(err)
	}
	if err := gb.Logout(context.Background()); err == nil {
		t.Fatal("logout 500 should error")
	}
	if gb.SessionToken() != "" {
		t.Fatal("session survived failed logout")
	}
	if _, err := gb.ListRows(context.Background(), "grahak", nil); err != nil {
		t.Fatal(err)
	}
	if seenAuth["/api/v1/tables/grahak/rows"] != "" {
		t.Fatalf("api key survived logout: %q", seenAuth["/api/v1/tables/grahak/rows"])
	}
	if err := gb.SetAPIKey("fake-key-2"); err != nil {
		t.Fatal(err)
	}
	gb.ClearAPIKey()
	if _, err := gb.ListRows(context.Background(), "grahak", nil); err != nil {
		t.Fatal(err)
	}
	if seenAuth["/api/v1/tables/grahak/rows"] != "" {
		t.Fatal("ClearAPIKey did not disable the key")
	}

	mode = "mfa"
	mfaClient, _ := NewClient(srv.URL, WithAPIKey("fake-key"))
	_, err := mfaClient.Login(context.Background(), "ram@example.com", "pw", nil)
	var mfaErr *MFARequiredError
	if !errors.As(err, &mfaErr) {
		t.Fatalf("err = %v, want MFARequiredError", err)
	}
	if _, err := mfaClient.ListRows(context.Background(), "grahak", nil); err != nil {
		t.Fatal(err)
	}
	if seenAuth["/api/v1/tables/grahak/rows"] != "" {
		t.Fatal("api key survived MFA-required login")
	}
}

func TestCookieJarRulesAudit4(t *testing.T) {
	var lastCookie string
	mode := "set"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			switch mode {
			case "set":
				w.Header().Add("Set-Cookie", "evil=1; Path=/")
				w.Header().Add("Set-Cookie", "__Host-gb_session=host-tok; Secure; Path=/")
				w.Header().Add("Set-Cookie", "gb_session=good-tok; Path=/; Max-Age=3600")
				envelopeOK(w, map[string]any{"status": "ok"})
			case "path":
				w.Header().Add("Set-Cookie", "gb_session=admin-tok; Path=/admin")
				envelopeOK(w, map[string]any{"status": "ok"})
			case "delete":
				w.Header().Add("Set-Cookie", "gb_session=; Path=/; Max-Age=0")
				envelopeOK(w, map[string]any{"status": "ok"})
			case "expired":
				w.Header().Add("Set-Cookie",
					"gb_session=ghost; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
				envelopeOK(w, map[string]any{"status": "ok"})
			case "redirect":
				w.Header().Add("Set-Cookie", "gb_session=redir-tok; Path=/")
				w.Header().Set("Location", "/api/v1/health")
				w.WriteHeader(302)
			case "error":
				w.Header().Add("Set-Cookie", "gb_session=error-tok; Path=/")
				w.WriteHeader(500)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": false,
					"error": map[string]any{"code": "internal", "message_en": "boom"},
				})
			}
		case "/api/v1/tables/grahak/rows":
			lastCookie = r.Header.Get("Cookie")
			envelopeOK(w, map[string]any{
				"rows": []any{}, "limit": 50, "offset": 0, "total": 0,
			})
		}
	}))
	defer srv.Close()
	gb, _ := NewClient(srv.URL)
	list := func() {
		t.Helper()
		if _, err := gb.ListRows(context.Background(), "grahak", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := gb.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	list()
	if lastCookie != "gb_session=good-tok" {
		t.Fatalf("cookie = %q, want only canonical gb_session", lastCookie)
	}
	mode = "path"
	_, _ = gb.Health(context.Background())
	list()
	if lastCookie != "" {
		t.Fatalf("Path=/admin cookie sent to /api: %q", lastCookie)
	}
	mode = "delete"
	_, _ = gb.Health(context.Background())
	list()
	if lastCookie != "" || gb.SessionToken() != "" {
		t.Fatalf("Max-Age=0 did not delete: %q %q", lastCookie, gb.SessionToken())
	}
	mode = "expired"
	_, _ = gb.Health(context.Background())
	list()
	if lastCookie != "" {
		t.Fatalf("expired cookie resurrected: %q", lastCookie)
	}
	mode = "redirect"
	if _, err := gb.Health(context.Background()); err == nil {
		t.Fatal("302 should be a ProtocolError, not followed")
	}
	list()
	if lastCookie != "" {
		t.Fatalf("redirect cookie stored: %q", lastCookie)
	}
	mode = "error"
	_, _ = gb.Health(context.Background())
	list()
	if lastCookie != "" {
		t.Fatalf("error-response cookie stored: %q", lastCookie)
	}
}

func TestBodyCapRetryClampAndTimeoutAudit4(t *testing.T) {
	mode := "cap"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "slow" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true`)
			w.(http.Flusher).Flush()
			time.Sleep(600 * time.Millisecond)
			fmt.Fprint(w, `,"data":{}}`)
			return
		}
		fmt.Fprint(w, strings.Repeat("x", maxBodyBytes+1))
	}))
	defer srv.Close()
	gb, _ := NewClient(srv.URL)
	_, err := gb.Health(context.Background())
	var tooLarge *PayloadTooLargeError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("err = %T %v, want PayloadTooLargeError", err, err)
	}

	events := make(chan Event, 4)
	parseSSE(context.Background(), strings.NewReader(
		"retry: 0\ndata: {}\n\nretry: " + "999999" + "999999\ndata: {}\n\n"), events)
	first, second := <-events, <-events
	if first.Retry == nil || *first.Retry != 250 ||
		second.Retry == nil || *second.Retry != 30000 {
		t.Fatalf("retry clamp = %v %v", first.Retry, second.Retry)
	}
	mode = "slow"
	slowClient, _ := NewClient(srv.URL, WithTimeout(200*time.Millisecond))
	start := time.Now()
	if _, err := slowClient.Health(context.Background()); err == nil {
		t.Fatal("slow body should time out (http.Client.Timeout covers body)")
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("timeout took %v", time.Since(start))
	}
	oversize := make(chan Event, 4)
	parseSSE(context.Background(), strings.NewReader(
		"data: "+strings.Repeat("x", maxSseBytes+1)+"\n\n"), oversize)
	if len(oversize) != 0 {
		t.Fatal("oversize SSE event was dispatched")
	}
}

// Audit4 L1/L3/L5/L7/L8/L9/L2 regressions (Task 188).

func TestAudit4FilterColumnValidated(t *testing.T) {
	for _, column := range []string{"a:b", `hidden:search_hi:"x",name`,
		"Balance", "", "9lives", "a b"} {
		if _, err := (Filter{Column: column, Op: OpEq, Value: 1}).encode(); err == nil {
			t.Fatalf("bad filter column %q accepted", column)
		}
	}
	if got, err := (Filter{Column: "balance", Op: OpGTE, Value: 100}).encode(); err != nil || got != "balance:gte:100" {
		t.Fatalf("good filter = %q, %v", got, err)
	}
}

func TestAudit4MFAErrorRedacted(t *testing.T) {
	err := &MFARequiredError{
		APIError: &Error{Code: "mfa_required", Status: 200,
			MessageEn: "Password accepted; MFA code required."},
		ChallengeToken: "chal-secret-188",
		ExpiresAt:      123,
	}
	for name, rendered := range map[string]string{
		"Error":  err.Error(),
		"String": err.String(),
		"v":      fmt.Sprintf("%v", err),
		"+v":     fmt.Sprintf("%+v", err),
		"#v":     fmt.Sprintf("%#v", err),
		"s":      fmt.Sprintf("%s", err),
		"q":      fmt.Sprintf("%q", err),
	} {
		if strings.Contains(rendered, "chal-secret-188") {
			t.Fatalf("%s leaks challenge token: %s", name, rendered)
		}
	}
	if !strings.Contains(fmt.Sprintf("%+v", err), "[redacted]") {
		t.Fatalf("+v should show redaction: %s", fmt.Sprintf("%+v", err))
	}
	if err.ChallengeToken != "chal-secret-188" {
		t.Fatal("field itself must stay readable for CompleteMFALogin")
	}
}

func TestAudit4SetupClearsStaleAuth(t *testing.T) {
	var sawCookie, sawCSRF string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		sawCSRF = r.Header.Get("X-CSRF-Token")
		w.WriteHeader(400)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    false,
			"error": map[string]any{"code": "validation", "message_en": "no"},
		})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL, WithSessionToken("stale-token"))
	gb.mu.Lock()
	gb.csrfToken = "stale-csrf"
	gb.user = map[string]any{"email": "purana@example.com"}
	gb.mu.Unlock()
	if _, err := gb.Setup(context.Background(),
		"naya@example.com", "pw", "tok"); err == nil {
		t.Fatal("setup should fail")
	}
	if gb.SessionToken() != "" || gb.User() != nil {
		t.Fatalf("stale auth survived setup: token=%q user=%v",
			gb.SessionToken(), gb.User())
	}
	if sawCookie != "" || sawCSRF != "" {
		t.Fatalf("setup carried stale cookie/csrf: %q %q", sawCookie, sawCSRF)
	}
}

func TestAudit4IterRowsRepeatingCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		envelopeOK(w, map[string]any{
			"rows": []any{map[string]any{"id": 1}},
			"limit": 100, "offset": 0, "total": 99,
			"next_cursor": "SAME",
		})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	count := 0
	err := gb.IterRows(context.Background(), "grahak", nil,
		func(Row) error { count++; return nil })
	var protoErr *ProtocolError
	if !errors.As(err, &protoErr) {
		t.Fatalf("err = %T %v, want *ProtocolError", err, err)
	}
	if count == 0 || count > 5 {
		t.Fatalf("rows before repeat error = %d", count)
	}
}

func TestAudit4ExportFilenameSanitised(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition",
			`attachment; filename="../../x.csv"`)
		fmt.Fprint(w, "id\n1\n")
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL)
	exported, err := gb.ExportCSV(context.Background(), "grahak")
	if err != nil {
		t.Fatal(err)
	}
	if exported.Filename != "x.csv" {
		t.Fatalf("filename = %q, want x.csv", exported.Filename)
	}
	if got := safeFilename(`..\..\y.csv`, "fallback.csv"); got != "y.csv" {
		t.Fatalf("windows traversal filename = %q", got)
	}
	if got := safeFilename("..", "fallback.csv"); got != "fallback.csv" {
		t.Fatalf("dotdot filename = %q", got)
	}
}

func TestAudit4ClientStateFootguns(t *testing.T) {
	// User() copy: caller mutation must not corrupt client state.
	gb, _ := NewClient("http://127.0.0.1:8765")
	gb.mu.Lock()
	gb.user = map[string]any{
		"email": "ram@example.com",
		"prefs": map[string]any{"lang": "hi"},
	}
	gb.mu.Unlock()
	user := gb.User()
	user["email"] = "badla@example.com"
	user["prefs"].(map[string]any)["lang"] = "en"
	if gb.User()["email"] != "ram@example.com" ||
		gb.User()["prefs"].(map[string]any)["lang"] != "hi" {
		t.Fatalf("User() shares internal map: %v", gb.User())
	}

	// WithTimeout either order; caller client never mutated.
	caller := &http.Client{Timeout: 9 * time.Second}
	gb1, _ := NewClient("http://127.0.0.1:8765",
		WithHTTPClient(caller), WithTimeout(3*time.Second))
	if caller.Timeout != 9*time.Second {
		t.Fatalf("caller client mutated: %v", caller.Timeout)
	}
	if gb1.httpClient == caller || gb1.httpClient.Timeout != 3*time.Second {
		t.Fatalf("timeout-after-client = %v", gb1.httpClient.Timeout)
	}
	gb2, _ := NewClient("http://127.0.0.1:8765",
		WithTimeout(4*time.Second), WithHTTPClient(caller))
	if gb2.httpClient.Timeout != 4*time.Second ||
		caller.Timeout != 9*time.Second {
		t.Fatalf("timeout-before-client = %v caller=%v",
			gb2.httpClient.Timeout, caller.Timeout)
	}

	// WithSessionToken before WithSessionCookie keeps the token
	// under the final cookie name.
	gb3, _ := NewClient("http://127.0.0.1:8765",
		WithSessionToken("tok-188"), WithSessionCookie("custom_session"))
	if gb3.SessionToken() != "tok-188" ||
		gb3.cookies["custom_session"].value != "tok-188" {
		t.Fatalf("session token under wrong name: %v", gb3.cookies)
	}

	// Nil id rejected client-side, never sent as "<nil>".
	if _, err := gb.GetRow(context.Background(), "grahak", nil); err == nil {
		t.Fatal("nil row id accepted")
	}
	var nilID *int
	if _, err := gb.GetRow(context.Background(), "grahak", nilID); err == nil {
		t.Fatal("typed nil row id accepted")
	}
}

func TestAudit4APIKeyScopeDocumentedRoutes(t *testing.T) {
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = r.Header.Get("Authorization")
		envelopeOK(w, map[string]any{"tables": []any{}})
	}))
	defer srv.Close()

	gb, _ := NewClient(srv.URL, WithAPIKey("secret-key"))
	if _, err := gb.ListTables(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := gb.ListWebhooks(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Documented exact scope (Audit4 L2): every table route,
	// including list/create/permissions; never webhooks/auth.
	if seen["/api/v1/tables"] != "Bearer secret-key" {
		t.Fatalf("list-tables auth = %q", seen["/api/v1/tables"])
	}
	if seen["/api/v1/webhooks"] != "" {
		t.Fatalf("api key leaked to webhooks: %q", seen["/api/v1/webhooks"])
	}
}
