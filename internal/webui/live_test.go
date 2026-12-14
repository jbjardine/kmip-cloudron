package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLiveShellAndAssets(t *testing.T) {
	h := Live()
	for _, path := range []string{"/", "/static/app.css", "/static/live.css", "/static/live.js"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d", path, w.Code)
			}
			if path == "/" {
				body := w.Body.String()
				if strings.Contains(body, "Studio NAS") || strings.Contains(body, "Sample data") {
					t.Fatal("live shell contains demonstration data")
				}
				if !strings.Contains(body, `/keygen.js`) || !strings.Contains(body, `/static/live.js`) {
					t.Fatal("missing live scripts")
				}
				csp := w.Header().Get("Content-Security-Policy")
				if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
					t.Fatal("unexpected content security policy")
				}
			}
		})
	}
}

func TestLiveScriptWithSyntheticAPI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "test/live.test.cjs")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("synthetic UI workflows failed: %v\n%s", err, output)
	}
}

func TestLiveRejectsWriteAndUnknownPaths(t *testing.T) {
	h := Live()
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/", http.StatusMethodNotAllowed},
		{http.MethodGet, "/not-a-page", http.StatusNotFound},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}
