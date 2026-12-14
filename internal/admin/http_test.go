package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jbjardine/kmip-cloudron/internal/pki"
)

type testVault struct {
	mu                      sync.Mutex
	mode, state             string
	setupCalls, unsealCalls int
}

func (v *testVault) Status() (string, string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.mode, v.state
}

func (v *testVault) Setup(mode, url, mount, token string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.setupCalls++
	v.mode, v.state = mode, "ready"
	return "synthetic-vault-recovery", nil
}

func (v *testVault) Unseal(key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.unsealCalls++
	if key != "synthetic-unseal-key" {
		return errors.New("synthetic failure")
	}
	v.state = "ready"
	return nil
}

func fakeIdentity(r *http.Request) (Principal, error) {
	switch r.Header.Get("X-Test-Principal") {
	case "admin":
		return Principal{ID: "admin-id", Name: "admin", Eligible: true}, nil
	case "operator":
		return Principal{ID: "operator-id", Name: "operator", Eligible: true}, nil
	case "operator2":
		return Principal{ID: "operator2-id", Name: "operator2", Eligible: true}, nil
	case "viewer":
		return Principal{ID: "viewer-id", Name: "viewer"}, nil
	default:
		return Principal{}, denied
	}
}

func testApp(t *testing.T) (*App, *pki.Registry, *testVault, string) {
	t.Helper()
	dir := t.TempDir()
	registry, err := pki.Open(filepath.Join(dir, "pki"), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = registry.Close() })
	vault := &testVault{mode: "manual", state: "sealed"}
	app, err := New(dir, true, fakeIdentity, registry, vault, "kmip.example.test", "5696")
	if err != nil {
		t.Fatal(err)
	}
	return app, registry, vault, dir
}

func callAPI(app http.Handler, who, method, action, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://kmip.example.test/api/"+action, strings.NewReader(body))
	r.Header.Set("X-Test-Principal", who)
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-KMIP-Request", "1")
	}
	for k, v := range headers {
		if v == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	app.ServeHTTP(w, r)
	return w
}

func expectCode(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status %d; want %d; body %s", w.Code, want, w.Body.String())
	}
}

func decodeResponse(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func bootstrap(t *testing.T, app *App) string {
	t.Helper()
	w := callAPI(app, "admin", http.MethodPost, "bootstrap", `{}`, nil)
	expectCode(t, w, http.StatusOK)
	code, ok := decodeResponse(t, w)["code"].(string)
	if !ok || len(code) < 32 {
		t.Fatal("bootstrap did not return a recovery code")
	}
	return code
}

func TestCloudronIdentityRequiresTrustedProxyAndUniqueActiveSCIMUser(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v2/Users" || r.URL.Query().Get("count") != "2" || r.Header.Get("Authorization") != "Bearer synthetic-scim-token" {
			http.Error(w, "bad synthetic request", http.StatusBadRequest)
			return
		}
		switch r.URL.Query().Get("filter") {
		case `userName eq "admin"`:
			_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"stable-admin-id","userName":"admin","active":true,"roles":[{"value":"admin"}]}]}`))
		case `userName eq "viewer"`:
			_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"stable-viewer-id","userName":"viewer","active":true,"roles":[]}]}`))
		case `userName eq "inactive"`:
			_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"inactive-id","userName":"inactive","active":false,"roles":[{"value":"admin"}]}]}`))
		case `userName eq "duplicate"`:
			_, _ = w.Write([]byte(`{"totalResults":2,"Resources":[{"id":"a","userName":"duplicate","active":true},{"id":"b","userName":"duplicate","active":true}]}`))
		case `userName eq "wrong-name"`:
			_, _ = w.Write([]byte(`{"totalResults":1,"Resources":[{"id":"a","userName":"somebody-else","active":true}]}`))
		case `userName eq "directory-error"`:
			http.Error(w, "synthetic directory failure", http.StatusServiceUnavailable)
		case `userName eq "malformed"`:
			_, _ = w.Write([]byte(`{"totalResults":1`))
		case `userName eq "oversized"`:
			_, _ = w.Write([]byte(strings.Repeat("x", 65537)))
		default:
			_, _ = w.Write([]byte(`{"totalResults":0,"Resources":[]}`))
		}
	}))
	t.Cleanup(server.Close)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDRON_PROXY_AUTH", "1")
	t.Setenv("CLOUDRON_PROXY_IP", origin.Hostname())
	t.Setenv("CLOUDRON_SCIM_ORIGIN", server.URL)
	t.Setenv("CLOUDRON_SCIM_TOKEN", "synthetic-scim-token")
	auth, err := Cloudron()
	if err != nil {
		t.Fatal(err)
	}
	trusted := net.JoinHostPort(origin.Hostname(), "12345")
	tests := []struct {
		name, remote   string
		headers        []string
		wantID         string
		eligible, deny bool
	}{
		{name: "admin", remote: trusted, headers: []string{"admin"}, wantID: "stable-admin-id", eligible: true},
		{name: "observer", remote: trusted, headers: []string{"viewer"}, wantID: "stable-viewer-id"},
		{name: "untrusted peer", remote: "192.0.2.9:12345", headers: []string{"admin"}, deny: true},
		{name: "missing header", remote: trusted, deny: true},
		{name: "multiple identity headers", remote: trusted, headers: []string{"admin", "viewer"}, deny: true},
		{name: "invalid login", remote: trusted, headers: []string{`admin" or active eq true`}, deny: true},
		{name: "inactive user", remote: trusted, headers: []string{"inactive"}, deny: true},
		{name: "ambiguous user", remote: trusted, headers: []string{"duplicate"}, deny: true},
		{name: "SCIM username mismatch", remote: trusted, headers: []string{"wrong-name"}, deny: true},
		{name: "missing user", remote: trusted, headers: []string{"missing"}, deny: true},
		{name: "directory unavailable", remote: trusted, headers: []string{"directory-error"}, deny: true},
		{name: "malformed directory response", remote: trusted, headers: []string{"malformed"}, deny: true},
		{name: "oversized directory response", remote: trusted, headers: []string{"oversized"}, deny: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://kmip.example.test/", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.headers {
				r.Header.Add("X-Remote-User", v)
			}
			principal, err := auth(r)
			if tc.deny {
				if err == nil {
					t.Fatalf("unexpected principal %+v", principal)
				}
				return
			}
			if err != nil || principal.ID != tc.wantID || principal.Eligible != tc.eligible {
				t.Fatalf("got %+v, %v", principal, err)
			}
		})
	}
	// An invalid origin must not enable an unverified proxy identity.
	t.Setenv("CLOUDRON_SCIM_ORIGIN", "http://192.0.2.2:3007")
	if _, err = Cloudron(); err == nil {
		t.Fatal("accepted SCIM origin not matching the trusted proxy")
	}
}

func TestBootstrapRolesAndAuthorization(t *testing.T) {
	app, _, vault, dir := testApp(t)
	for _, path := range []string{"/", "/keygen.js"} {
		w := httptest.NewRecorder()
		app.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://kmip.example.test"+path, nil))
		expectCode(t, w, http.StatusForbidden)
	}
	health := httptest.NewRecorder()
	app.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "http://kmip.example.test/health", nil))
	expectCode(t, health, http.StatusOK)
	expectCode(t, callAPI(app, "", http.MethodGet, "state", "", nil), http.StatusForbidden)
	expectCode(t, callAPI(app, "viewer", http.MethodPost, "bootstrap", `{}`, nil), http.StatusForbidden)
	code := bootstrap(t, app)
	stateBytes, err := os.ReadFile(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateBytes), code) {
		t.Fatal("recovery code stored in plaintext")
	}
	expectCode(t, callAPI(app, "operator", http.MethodPost, "bootstrap", `{}`, nil), http.StatusForbidden)

	// A new SSO identity has no privileges until explicitly assigned a role.
	viewerState := callAPI(app, "viewer", http.MethodGet, "state", "", nil)
	expectCode(t, viewerState, http.StatusOK)
	before := decodeResponse(t, viewerState)
	if before["user"].(map[string]any)["role"] != "none" {
		t.Fatalf("unexpected default role: %v", before)
	}
	expectCode(t, callAPI(app, "viewer", http.MethodPost, "role", `{"id":"viewer-id","role":"admin"}`, nil), http.StatusForbidden)
	expectCode(t, callAPI(app, "admin", http.MethodPost, "role", `{"id":"viewer-id","role":"observer"}`, nil), http.StatusOK)
	viewerState = callAPI(app, "viewer", http.MethodGet, "state", "", nil)
	after := decodeResponse(t, viewerState)
	if after["user"].(map[string]any)["role"] != "observer" {
		t.Fatal("observer role not applied")
	}
	if _, exists := after["ca"]; exists {
		t.Fatal("observer received administrator-only CA data")
	}
	if users := after["users"].([]any); len(users) != 0 {
		t.Fatal("observer received user management data")
	}
	for _, action := range []string{"setup", "unseal", "issue", "confirm", "revoke", "role"} {
		expectCode(t, callAPI(app, "viewer", http.MethodPost, action, `{}`, nil), http.StatusForbidden)
	}
	vault.mu.Lock()
	calls := vault.setupCalls + vault.unsealCalls
	vault.mu.Unlock()
	if calls != 0 {
		t.Fatal("observer reached a vault write")
	}
	// Prevent removing the last administrator through ordinary role management.
	expectCode(t, callAPI(app, "admin", http.MethodPost, "role", `{"id":"admin-id","role":"observer"}`, nil), http.StatusConflict)
	adminState := decodeResponse(t, callAPI(app, "admin", http.MethodGet, "state", "", nil))
	if adminState["user"].(map[string]any)["role"] != "admin" {
		t.Fatal("last administrator lost access")
	}
}

func TestRecoveryCodeIsSingleUseAndRotated(t *testing.T) {
	app, registry, vault, dir := testApp(t)
	code := bootstrap(t, app)
	request := func(who, code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"code": code})
		return callAPI(app, who, http.MethodPost, "recover", string(body), nil)
	}
	expectCode(t, request("viewer", code), http.StatusForbidden)
	expectCode(t, request("operator", "wrong-code"), http.StatusForbidden)
	w := request("operator", code)
	expectCode(t, w, http.StatusOK)
	newCode := decodeResponse(t, w)["code"].(string)
	if newCode == "" || newCode == code {
		t.Fatal("recovery code was not rotated")
	}
	expectCode(t, request("operator2", code), http.StatusForbidden)
	expectCode(t, callAPI(app, "admin", http.MethodPost, "role", `{"id":"admin-id","role":"admin"}`, nil), http.StatusForbidden)
	newState := decodeResponse(t, callAPI(app, "operator", http.MethodGet, "state", "", nil))
	if newState["user"].(map[string]any)["role"] != "admin" {
		t.Fatal("recovered identity is not administrator")
	}

	// A normal process restart must preserve grants and the rotated code.
	restarted, err := New(dir, false, fakeIdentity, registry, vault, "kmip.example.test", "5696")
	if err != nil {
		t.Fatal(err)
	}
	expectCode(t, requestOn(restarted, "operator2", "recover", code), http.StatusForbidden)
	w = requestOn(restarted, "operator2", "recover", newCode)
	expectCode(t, w, http.StatusOK)
	if rotated := decodeResponse(t, w)["code"].(string); rotated == newCode || rotated == "" {
		t.Fatal("recovered code reused")
	}
	if _, err = New(t.TempDir(), false, fakeIdentity, registry, vault, "kmip.example.test", "5696"); err == nil {
		t.Fatal("missing account state silently reinitialized")
	}
}

func requestOn(app *App, who, action, code string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"code": code})
	return callAPI(app, who, http.MethodPost, action, string(body), nil)
}

func TestConcurrentRecoveryAllowsOnlyOneUse(t *testing.T) {
	app, _, _, _ := testApp(t)
	code := bootstrap(t, app)
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for _, who := range []string{"operator", "operator2"} {
		wg.Add(1)
		go func(who string) { defer wg.Done(); statuses <- requestOn(app, who, "recover", code).Code }(who)
	}
	wg.Wait()
	close(statuses)
	counts := map[int]int{}
	for code := range statuses {
		counts[code]++
	}
	if counts[http.StatusOK] != 1 || counts[http.StatusForbidden] != 1 {
		t.Fatalf("recovery results: %v", counts)
	}
}

func TestMutationsRequireSameOriginJSONAndAdmin(t *testing.T) {
	app, _, vault, dir := testApp(t)
	bootstrap(t, app)
	for _, tc := range []struct {
		name, method, body string
		headers            map[string]string
		want               int
	}{
		{name: "GET cannot mutate", method: http.MethodGet, body: `{}`, want: http.StatusForbidden},
		{name: "missing custom header", method: http.MethodPost, body: `{}`, headers: map[string]string{"X-KMIP-Request": ""}, want: http.StatusForbidden},
		{name: "form encoding", method: http.MethodPost, body: `{}`, headers: map[string]string{"Content-Type": "text/plain"}, want: http.StatusForbidden},
		{name: "cross site", method: http.MethodPost, body: `{}`, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, want: http.StatusForbidden},
		{name: "unknown JSON field", method: http.MethodPost, body: `{"unexpected":true}`, want: http.StatusBadRequest},
		{name: "multiple JSON values", method: http.MethodPost, body: `{} {}`, want: http.StatusBadRequest},
		{name: "oversized JSON", method: http.MethodPost, body: `{"mode":"` + strings.Repeat("x", 70000) + `"}`, want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectCode(t, callAPI(app, "admin", tc.method, "setup", tc.body, tc.headers), tc.want)
		})
	}
	vault.mu.Lock()
	calls := vault.setupCalls
	vault.mu.Unlock()
	if calls != 0 {
		t.Fatal("invalid request reached the vault")
	}
	expectCode(t, callAPI(app, "viewer", http.MethodPost, "setup", `{"mode":"auto"}`, nil), http.StatusForbidden)
	expectCode(t, callAPI(app, "admin", http.MethodPost, "setup", `{"mode":"unknown"}`, nil), http.StatusBadRequest)
	w := callAPI(app, "admin", http.MethodPost, "setup", `{"mode":"auto","token":"synthetic-token-never-log"}`, nil)
	expectCode(t, w, http.StatusOK)
	if decodeResponse(t, w)["recovery"] != "synthetic-vault-recovery" {
		t.Fatal("missing setup result")
	}
	state := callAPI(app, "admin", http.MethodGet, "state", "", nil)
	if strings.Contains(state.Body.String(), "synthetic-token-never-log") || strings.Contains(state.Body.String(), "synthetic-vault-recovery") {
		t.Fatal("secret leaked into state or audit events")
	}
	accounts, err := os.ReadFile(filepath.Join(dir, "accounts.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(accounts), "synthetic-token-never-log") || strings.Contains(string(accounts), "synthetic-vault-recovery") {
		t.Fatal("vault secret persisted in account state")
	}
	badUnseal := callAPI(app, "admin", http.MethodPost, "unseal", `{"key":"synthetic-bad-key"}`, nil)
	expectCode(t, badUnseal, http.StatusConflict)
	if strings.Contains(badUnseal.Body.String(), "synthetic-bad-key") || strings.Contains(badUnseal.Body.String(), "synthetic failure") {
		t.Fatal("unseal failure exposed an input or backend error")
	}
}

func TestIssueAndRevokeRequireAdminAndReadyVault(t *testing.T) {
	app, registry, _, _ := testApp(t)
	bootstrap(t, app)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	body, _ := json.Marshal(map[string]string{"name": "Synthetic NAS", "csr": csr})
	expectCode(t, callAPI(app, "admin", http.MethodPost, "issue", string(body), nil), http.StatusConflict)
	if len(registry.Devices()) != 0 {
		t.Fatal("issued a certificate with a locked vault")
	}
	expectCode(t, callAPI(app, "admin", http.MethodPost, "setup", `{"mode":"auto"}`, nil), http.StatusOK)
	expectCode(t, callAPI(app, "viewer", http.MethodPost, "issue", string(body), nil), http.StatusForbidden)
	w := callAPI(app, "admin", http.MethodPost, "issue", string(body), nil)
	expectCode(t, w, http.StatusOK)
	issued := decodeResponse(t, w)
	deviceID, ok := issued["id"].(string)
	if !ok || deviceID == "" {
		t.Fatal("issue did not return an ID")
	}
	cert, _ := pem.Decode([]byte(issued["cert"].(string)))
	if cert == nil {
		t.Fatal("issue did not return a certificate")
	}
	sum := sha256.Sum256(cert.Bytes)
	fp := hex.EncodeToString(sum[:])
	if id, err := registry.Resolve(fp); err != nil || id != deviceID {
		t.Fatalf("issued identity cannot resolve: %s %v", id, err)
	}
	revokeBody := fmt.Sprintf(`{"id":%q}`, deviceID)
	expectCode(t, callAPI(app, "viewer", http.MethodPost, "revoke", revokeBody, nil), http.StatusForbidden)
	if _, err = registry.Resolve(fp); err != nil {
		t.Fatal("observer caused a revocation")
	}
	expectCode(t, callAPI(app, "admin", http.MethodPost, "revoke", revokeBody, nil), http.StatusOK)
	if _, err = registry.Resolve(fp); !errors.Is(err, pki.ErrNotAuthorized) {
		t.Fatalf("revoked identity still resolves: %v", err)
	}
}
