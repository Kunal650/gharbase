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
