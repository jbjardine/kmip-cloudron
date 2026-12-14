package webui

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed templates/live.html static/app.css static/live.css static/live.js static/onboarding.css static/nas.svg
var liveAssets embed.FS

// Live serves the production UI shell. The caller must enforce Cloudron SSO
// and mount /api/ separately. No data or permissions are inferred by this
// handler; all are supplied by the API.
func Live() http.Handler {
	static, err := fs.Sub(liveAssets, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(static))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		body, err := liveAssets.ReadFile("templates/live.html")
		if err != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(body)
	})
	return mux
}
