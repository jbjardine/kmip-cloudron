package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDemoNavigation(t *testing.T) {
	h := Handler()
	for _, path := range []string{"/", "/nas", "/certificates", "/activity", "/users", "/settings"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("GET %s = %d", path, w.Code)
			}
			body := w.Body.String()
			if !strings.Contains(body, "Sample data") || !strings.Contains(body, `aria-current="page"`) {
				t.Fatalf("page must label sample data and active navigation")
			}
			if w.Header().Get("Content-Security-Policy") == "" {
				t.Fatal("missing content security policy")
			}
		})
	}
}

func TestDemoIsReadOnly(t *testing.T) {
	h := Handler()
	for _, tc := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/", http.StatusMethodNotAllowed},
		{http.MethodGet, "/unknown", http.StatusNotFound},
		{http.MethodGet, "/static/app.css", http.StatusOK},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}
