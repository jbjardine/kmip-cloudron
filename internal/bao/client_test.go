package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

const (
	ownerA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ownerB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idOne  = "01234567-89ab-4cde-8f01-23456789abcd"
	idTwo  = "01234567-89ab-4cde-8f01-23456789abce"
)

// fakeKV is a deliberately small KV v2 fixture. The integration suite must
// additionally validate the real OpenBao wire protocol and persistence.
type fakeKV struct {
	mu      sync.Mutex
	records map[string]record
	paths   []string
}

func (f *fakeKV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("X-Vault-Token") != "fixture-token" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	f.paths = append(f.paths, r.URL.Path)
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 || parts[0] != "v1" || parts[1] != "kmip" {
		http.Error(w, "bad fixture route", http.StatusInternalServerError)
		return
	}
	if parts[2] == "metadata" && len(parts) == 4 && r.Method == "LIST" {
		keys := []string{}
		prefix := parts[3] + "/"
		for key := range f.records {
			if strings.HasPrefix(key, prefix) {
				keys = append(keys, strings.TrimPrefix(key, prefix))
			}
		}
		if len(keys) == 0 {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[]}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"keys": keys}})
		return
	}
	if parts[2] != "data" || len(parts) != 5 {
		http.Error(w, "bad fixture route", http.StatusInternalServerError)
		return
	}
	key := parts[3] + "/" + parts[4]
	switch r.Method {
	case http.MethodPost:
		var body struct {
			Options struct {
				CAS *int `json:"cas"`
			} `json:"options"`
			Data record `json:"data"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Options.CAS == nil || *body.Options.CAS != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, ok := f.records[key]; ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.records[key] = body.Data
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		value, ok := f.records[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"errors":[]}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": value}})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func TestPutGetLocateIsolationAndCAS(t *testing.T) {
	f := &fakeKV{records: map[string]record{}}
	s := httptest.NewServer(f)
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	a := []byte{0, 1, 2, 255}
	if err := c.Put(ctx, ownerA, idOne, "same name", a); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ctx, ownerA, idTwo, "second", []byte("second-secret")); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ctx, ownerB, idOne, "same name", []byte("different-owner")); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(ctx, ownerA, idOne, "replacement", []byte("must-not-replace")); err == nil {
		t.Fatal("duplicate ID was overwritten")
	}
	got, err := c.Get(ctx, ownerA, idOne)
	if err != nil || !reflect.DeepEqual(got, a) {
		t.Fatalf("Get owner A = %v, %v", got, err)
	}
	got, err = c.Get(ctx, ownerB, idOne)
	if err != nil || string(got) != "different-owner" {
		t.Fatalf("Get owner B = %q, %v", got, err)
	}
	_, err = c.Get(ctx, ownerB, idTwo)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected isolated record to be absent, got %v", err)
	}
	for _, tc := range []struct {
		owner, name string
		want        []string
	}{
		{ownerA, "same name", []string{idOne}},
		{ownerB, "same name", []string{idOne}},
		{ownerA, "", []string{idOne, idTwo}},
		{ownerB, "second", []string{}},
		{strings.Repeat("c", 64), "", []string{}},
	} {
		got, err := c.Locate(ctx, tc.owner, tc.name)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("Locate(%s, %q) = %v, %v; want %v", tc.owner[:1], tc.name, got, err, tc.want)
		}
	}
	for _, path := range f.paths {
		if strings.Contains(path, "same name") || strings.Contains(path, "second-secret") {
			t.Fatalf("sensitive value appeared in URL path: %q", path)
		}
	}
}

func TestConcurrentPutDoesNotOverwrite(t *testing.T) {
	f := &fakeKV{records: map[string]record{}}
	s := httptest.NewServer(f)
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, value := range []string{"first", "second"} {
		wg.Add(1)
		go func(v string) {
			defer wg.Done()
			results <- c.Put(context.Background(), ownerA, idOne, "name", []byte(v))
		}(value)
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly one successful creation, got %d", successes)
	}
}

func TestUnnamedRecordRoundTrip(t *testing.T) {
	f := &fakeKV{records: map[string]record{}}
	s := httptest.NewServer(f)
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Put(ctx, ownerA, idOne, "", []byte("unnamed")); err != nil {
		t.Fatalf("create unnamed record: %v", err)
	}
	got, err := c.Get(ctx, ownerA, idOne)
	if err != nil || string(got) != "unnamed" {
		t.Fatalf("get unnamed record: %v", err)
	}
	ids, err := c.Locate(ctx, ownerA, "")
	if err != nil || !reflect.DeepEqual(ids, []string{idOne}) {
		t.Fatalf("list unnamed record: %v", err)
	}
	ids, err = c.Locate(ctx, ownerA, "other")
	if err != nil || len(ids) != 0 {
		t.Fatalf("unnamed record matched a nonempty name: %v", err)
	}
}

func TestReadRejectsNullName(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `{"data":{"data":{"schema":1,"name":null,"value":"c2VjcmV0"}}}`)
	}))
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), ownerA, idOne); err == nil {
		t.Fatal("null name was accepted as an absent name")
	}
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	for _, tc := range []struct{ name, base, mount, token string }{
		{"remote plaintext", "http://example.test", "kmip", "token"},
		{"dns loopback plaintext", "http://localhost:8200", "kmip", "token"},
		{"userinfo", "https://user:secret@example.test", "kmip", "token"},
		{"query", "https://example.test/?x=secret", "kmip", "token"},
		{"traversal mount", "https://example.test", "kmip/../other", "token"},
		{"escaped traversal", "https://example.test/%2e%2e", "kmip", "token"},
		{"blank token", "https://example.test", "kmip", ""},
		{"token newline", "https://example.test", "kmip", "token\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.base, tc.mount, tc.token); err == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	if _, err := New("https://example.test/proxy", "nested/kmip/", "token"); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestUntrustedStatusAndBodyAreNotReported(t *testing.T) {
	secret := "never-log-this-token-or-secret"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"errors":[%q]}`, secret)
	}))
	defer s.Close()
	c, err := New(s.URL, "kmip", secret)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Get(context.Background(), ownerA, idOne)
	if err == nil || errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe 404 handling: %v", err)
	}
	_, err = c.Locate(context.Background(), ownerA, "")
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("unsafe list handling: %v", err)
	}
}

func TestMissingResponseRequiresEmptyErrorsArray(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		missing    bool
	}{
		{"standard missing", `{"errors":[]}`, true},
		{"null errors", `{"errors":null}`, false},
		{"missing errors", `{"error":"route not found"}`, false},
		{"reported route error", `{"errors":["no handler for route"]}`, false},
		{"invalid JSON", `<html>404</html>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			c, err := New(s.URL, "kmip", "fixture-token")
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Get(context.Background(), ownerA, idOne)
			if errors.Is(err, fs.ErrNotExist) != tc.missing {
				t.Fatalf("Get error = %v", err)
			}
			ids, err := c.Locate(context.Background(), ownerA, "")
			if tc.missing && (err != nil || len(ids) != 0) {
				t.Fatalf("empty list = %v, %v", ids, err)
			}
			if !tc.missing && err == nil {
				t.Fatal("invalid 404 treated as an empty vault")
			}
		})
	}
}

func TestLocateRejectsUnexpectedMetadataAndUnreadableRecords(t *testing.T) {
	for _, tc := range []struct{ name, keys string }{
		{"nested path", `{"data":{"keys":["../other/"]}}`},
		{"missing keys", `{"data":{}}`},
		{"valid but unreadable", `{"data":{"keys":["01234567-89ab-4cde-8f01-23456789abcd"]}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "LIST" {
					fmt.Fprint(w, tc.keys)
					return
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			defer s.Close()
			c, err := New(s.URL, "kmip", "fixture-token")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Locate(context.Background(), ownerA, ""); err == nil {
				t.Fatal("incomplete or invalid list accepted")
			}
		})
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var mu sync.Mutex
	called := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { mu.Lock(); called = true; mu.Unlock() }))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), ownerA, idOne); err == nil {
		t.Fatal("redirect accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if called {
		t.Fatal("redirect target received the request")
	}
}

func TestCertificateValidationAndContextCancellation(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(context.Background(), ownerA, idOne); err == nil {
		t.Fatal("self-signed certificate accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Get(ctx, ownerA, idOne); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestInvalidIdentifiersNeverReachServer(t *testing.T) {
	called := false
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer s.Close()
	c, err := New(s.URL, "kmip", "fixture-token")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Put(ctx, "../owner", idOne, "name", nil); err == nil {
		t.Fatal("invalid owner accepted")
	}
	if _, err := c.Get(ctx, ownerA, "../id"); err == nil {
		t.Fatal("invalid ID accepted")
	}
	if _, err := c.Locate(ctx, ownerA, "name\x00"); err == nil {
		t.Fatal("invalid name accepted")
	}
	if called {
		t.Fatal("invalid input reached OpenBao")
	}
}
